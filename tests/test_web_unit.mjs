import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

class MockTextNode {
  constructor(value) {
    this.nodeType = 3;
    this.nodeValue = String(value ?? "");
    this.parentNode = null;
  }

  get textContent() {
    return this.nodeValue;
  }

  remove() {
    if (this.parentNode) {
      const idx = this.parentNode.childNodes.indexOf(this);
      if (idx !== -1) this.parentNode.childNodes.splice(idx, 1);
      this.parentNode = null;
    }
  }
}

class MockClassList {
  constructor(owner) {
    this.owner = owner;
  }

  _tokens() {
    return String(this.owner.className || "").split(/\s+/).filter(Boolean);
  }

  _save(tokens) {
    this.owner.className = tokens.join(" ");
  }

  contains(cls) {
    return this._tokens().includes(cls);
  }

  add(...classes) {
    const set = new Set(this._tokens());
    for (const c of classes) {
      if (c) set.add(c);
    }
    this._save(Array.from(set));
  }

  remove(...classes) {
    const drop = new Set(classes);
    this._save(this._tokens().filter((c) => !drop.has(c)));
  }

  toggle(cls, force) {
    const has = this.contains(cls);
    const next = force === undefined ? !has : Boolean(force);
    if (next) this.add(cls);
    else this.remove(cls);
    return next;
  }
}

function toDataAttrName(prop) {
  return `data-${String(prop).replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
}

function fromDataAttrName(attr) {
  return attr.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function matchesSingleSelector(el, rawSel) {
  let sel = rawSel.trim();
  if (!sel) return false;
  let mustBeChecked = false;
  let mustNotBeDisabled = false;
  let forbiddenTabindex = null;

  if (sel.includes(":checked")) {
    mustBeChecked = true;
    sel = sel.replaceAll(":checked", "");
  }
  if (sel.includes(":not([disabled])")) {
    mustNotBeDisabled = true;
    sel = sel.replaceAll(":not([disabled])", "");
  }
  const notTab = sel.match(/:not\(\[tabindex="([^"]+)"\]\)/);
  if (notTab) {
    forbiddenTabindex = notTab[1];
    sel = sel.replace(notTab[0], "");
  }

  const attrMatches = [];
  sel = sel.replace(/\[([^\]=]+)(?:="([^"]*)")?\]/g, (_, name, val) => {
    attrMatches.push([name.trim(), val]);
    return "";
  });

  const idMatch = sel.match(/#([A-Za-z0-9_-]+)/);
  if (idMatch) sel = sel.replace(idMatch[0], "");
  const classMatches = [];
  sel = sel.replace(/\.([A-Za-z0-9_-]+)/g, (_, cls) => {
    classMatches.push(cls);
    return "";
  });
  const tag = sel.trim().toUpperCase();

  if (tag && tag !== "*" && el.tagName !== tag) return false;
  if (idMatch && el.id !== idMatch[1]) return false;
  for (const cls of classMatches) {
    if (!el.classList.contains(cls)) return false;
  }
  for (const [name, val] of attrMatches) {
    const present =
      el.attributes.has(name) ||
      (name === "hidden" && el.hidden) ||
      (name === "disabled" && el.disabled) ||
      (name === "href" && Boolean(el.href)) ||
      (name === "type" && Boolean(el.type)) ||
      (name === "tabindex" && el.tabIndex !== undefined && el.tabIndex !== null && el._tabIndexSet);
    if (!present) return false;
    if (val !== undefined) {
      const actual =
        name === "tabindex" && el._tabIndexSet
          ? String(el.tabIndex)
          : el.attributes.get(name) ?? (name === "name" ? el.name : name === "type" ? el.type : "");
      if (String(actual) !== val) return false;
    }
  }
  if (mustBeChecked && !el.checked) return false;
  if (mustNotBeDisabled && el.disabled) return false;
  if (forbiddenTabindex !== null) {
    const cur = el.attributes.get("tabindex") ?? (el._tabIndexSet ? String(el.tabIndex) : null);
    if (cur === forbiddenTabindex) return false;
  }
  return true;
}

function matchesSelector(el, selectorList) {
  return String(selectorList || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .some((part) => {
      if (part.includes(">")) {
        const segs = part.split(">").map((s) => s.trim());
        const last = segs[segs.length - 1];
        const prev = segs[segs.length - 2];
        if (!matchesSingleSelector(el, last)) return false;
        if (prev === ":scope") return true;
        return Boolean(el.parentNode && matchesSingleSelector(el.parentNode, prev));
      }
      return matchesSingleSelector(el, part);
    });
}

class MockElement {
  constructor(tagName, ownerDocument = null) {
    this.nodeType = 1;
    this.tagName = String(tagName || "div").toUpperCase();
    this.ownerDocument = ownerDocument;
    this.childNodes = [];
    this.attributes = new Map();
    this.parentNode = null;
    this._connectedRoot = false;
    this.className = "";
    this.classList = new MockClassList(this);
    this.id = "";
    this.name = "";
    this.type = "";
    this.href = "";
    this.target = "";
    this.rel = "";
    this.title = "";
    this.placeholder = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.open = false;
    this.inert = false;
    this.isContentEditable = false;
    this._tabIndex = 0;
    this._tabIndexSet = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.clientHeight = 0;
    this.style = {};
    this.listeners = new Map();
    this._customValidityOk = null;
    this.files = [];

    const self = this;
    this.dataset = new Proxy(
      {},
      {
        get(_target, prop) {
          if (typeof prop !== "string") return undefined;
          return self.attributes.get(toDataAttrName(prop));
        },
        set(_target, prop, value) {
          self.attributes.set(toDataAttrName(prop), String(value));
          return true;
        },
        ownKeys() {
          return Array.from(self.attributes.keys())
            .filter((k) => k.startsWith("data-"))
            .map(fromDataAttrName);
        },
      }
    );
  }

  get tabIndex() {
    return this._tabIndex;
  }

  set tabIndex(v) {
    this._tabIndex = Number(v);
    this._tabIndexSet = true;
    this.attributes.set("tabindex", String(v));
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }

  get childElementCount() {
    let count = 0;
    for (const n of this.childNodes) {
      if (n.nodeType === 1) count += 1;
    }
    return count;
  }

  get firstElementChild() {
    for (const n of this.childNodes) {
      if (n.nodeType === 1) return n;
    }
    return null;
  }

  get lastElementChild() {
    for (let i = this.childNodes.length - 1; i >= 0; i -= 1) {
      if (this.childNodes[i].nodeType === 1) return this.childNodes[i];
    }
    return null;
  }

  get lastChild() {
    return this.childNodes.length > 0 ? this.childNodes[this.childNodes.length - 1] : null;
  }

  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur._connectedRoot) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  get textContent() {
    return this.childNodes.map((n) => n.textContent).join("");
  }

  set textContent(val) {
    for (const child of this.childNodes) child.parentNode = null;
    if (val === "" || val === null || val === undefined) {
      this.childNodes = [];
    } else {
      const tn = new MockTextNode(String(val));
      tn.parentNode = this;
      this.childNodes = [tn];
    }
  }

  _adopt(node) {
    const n = typeof node === "string" ? new MockTextNode(node) : node;
    if (n.nodeType === 11) {
      const items = [...n.childNodes];
      n.childNodes = [];
      return items.flatMap((child) => this._adopt(child));
    }
    if (n.parentNode) {
      const idx = n.parentNode.childNodes.indexOf(n);
      if (idx !== -1) n.parentNode.childNodes.splice(idx, 1);
    }
    n.parentNode = this;
    return [n];
  }

  appendChild(node) {
    const items = this._adopt(node);
    this.childNodes.push(...items);
    return node;
  }

  append(...nodes) {
    for (const node of nodes) {
      this.childNodes.push(...this._adopt(node));
    }
  }

  insertBefore(node, refNode) {
    const items = this._adopt(node);
    if (!refNode) {
      this.childNodes.push(...items);
      return node;
    }
    const idx = this.childNodes.indexOf(refNode);
    if (idx === -1) {
      this.childNodes.push(...items);
    } else {
      this.childNodes.splice(idx, 0, ...items);
    }
    return node;
  }

  replaceChildren(...nodes) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    this.append(...nodes);
  }

  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    const idx = parent.childNodes.indexOf(this);
    if (idx === -1) return;
    this.parentNode = null;
    const adopted = nodes.flatMap((n) => parent._adopt(n));
    parent.childNodes.splice(idx, 1, ...adopted);
  }

  remove() {
    if (this.parentNode) {
      const idx = this.parentNode.childNodes.indexOf(this);
      if (idx !== -1) this.parentNode.childNodes.splice(idx, 1);
      this.parentNode = null;
    }
  }

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  setAttribute(name, value) {
    const s = String(value);
    this.attributes.set(name, s);
    if (name === "id") this.id = s;
    if (name === "name") this.name = s;
    if (name === "href") this.href = s;
    if (name === "tabindex") {
      this._tabIndex = Number(s);
      this._tabIndexSet = true;
    }
  }

  getAttribute(name) {
    if (name === "id" && this.id) return this.id;
    if (name === "name" && this.name) return this.name;
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx !== -1) list.splice(idx, 1);
  }

  dispatchEvent(ev) {
    const eventObj =
      ev && typeof ev === "object"
        ? ev
        : { type: String(ev), cancelable: true };
    const wrapped = {
      type: eventObj.type,
      target: eventObj.target || this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      ...eventObj,
    };
    wrapped.currentTarget = this;
    if (!wrapped.target) wrapped.target = this;
    if (typeof wrapped.preventDefault !== "function") {
      wrapped.preventDefault = () => {
        wrapped.defaultPrevented = true;
      };
    }
    for (const fn of this.listeners.get(wrapped.type) || []) {
      fn.call(this, wrapped);
    }
    return !wrapped.defaultPrevented;
  }

  click() {
    if (this.disabled) return;
    this.dispatchEvent({ type: "click" });
  }

  focus() {
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  blur() {
    if (this.ownerDocument && this.ownerDocument.activeElement === this) {
      this.ownerDocument.activeElement = this.ownerDocument.body || null;
    }
  }

  reset() {
    for (const ctrl of this.querySelectorAll("input, textarea, select")) {
      if (ctrl.type === "checkbox") ctrl.checked = false;
      else ctrl.value = "";
    }
  }

  checkValidity() {
    if (typeof this._customValidityOk === "boolean") return this._customValidityOk;
    if (this.tagName === "INPUT" && this.type === "url" && this.value) {
      try {
        const u = new URL(this.value);
        return u.protocol === "http:" || u.protocol === "https:";
      } catch {
        return false;
      }
    }
    if (this.tagName === "FORM") {
      return this.querySelectorAll("input, textarea, select").every((c) => c.checkValidity());
    }
    return true;
  }

  reportValidity() {
    return this.checkValidity();
  }

  requestSubmit() {
    if (!this.checkValidity()) return;
    this.dispatchEvent({ type: "submit", cancelable: true });
  }

  querySelectorAll(selector) {
    const matches = [];
    const directScope = String(selector).trim().startsWith(":scope >");
    const walk = (root, depth = 0) => {
      for (const child of root.children || []) {
        if (directScope && depth > 0) continue;
        if (matchesSelector(child, selector)) {
          matches.push(child);
        }
        if (!directScope) walk(child, depth + 1);
      }
    };
    walk(this, 0);
    return matches;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

class MockDocumentFragment {
  constructor() {
    this.nodeType = 11;
    this.childNodes = [];
  }
  appendChild(node) {
    this.childNodes.push(node);
    return node;
  }
}

function createStorageMock() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    clear: () => map.clear(),
    _map: map,
  };
}

function installMockDom({
  elementSpecs = [],
  search = "",
  cookieEnabled = true,
  confirmFn = () => true,
  promptFn = () => null,
} = {}) {
  const prevDescriptors = {
    document: Object.getOwnPropertyDescriptor(globalThis, "document"),
    window: Object.getOwnPropertyDescriptor(globalThis, "window"),
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    localStorage: Object.getOwnPropertyDescriptor(globalThis, "localStorage"),
    sessionStorage: Object.getOwnPropertyDescriptor(globalThis, "sessionStorage"),
    Option: Object.getOwnPropertyDescriptor(globalThis, "Option"),
    EventSource: Object.getOwnPropertyDescriptor(globalThis, "EventSource"),
    BroadcastChannel: Object.getOwnPropertyDescriptor(globalThis, "BroadcastChannel"),
    fetch: Object.getOwnPropertyDescriptor(globalThis, "fetch"),
  };

  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  const doc = {
    hidden: false,
    activeElement: null,
    documentElement: null,
    body: null,
    createElement(tag) {
      return new MockElement(tag, doc);
    },
    createTextNode(text) {
      return new MockTextNode(text);
    },
    createDocumentFragment() {
      return new MockDocumentFragment();
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
    querySelector(sel) {
      return doc.body.querySelector(sel);
    },
    querySelectorAll(sel) {
      return doc.body.querySelectorAll(sel);
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      for (const fn of [...(docListeners.get(ev.type) || [])]) fn(ev);
    },
  };

  doc.documentElement = new MockElement("html", doc);
  doc.documentElement._connectedRoot = true;
  doc.body = new MockElement("body", doc);
  doc.documentElement.appendChild(doc.body);
  doc.activeElement = doc.body;

  const registerEl = (id, tag = "div", parent = doc.body, opts = {}) => {
    const el = new MockElement(tag, doc);
    el.id = id;
    if (opts.type) el.type = opts.type;
    if (opts.name) el.name = opts.name;
    if (opts.value !== undefined) el.value = opts.value;
    if (opts.checked !== undefined) el.checked = opts.checked;
    if (opts.hidden !== undefined) el.hidden = opts.hidden;
    if (opts.disabled !== undefined) el.disabled = opts.disabled;
    if (opts.className) el.className = opts.className;
    if (opts.dataset) {
      for (const [k, v] of Object.entries(opts.dataset)) el.dataset[k] = v;
    }
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) el.setAttribute(k, v);
    }
    parent.appendChild(el);
    byId.set(id, el);
    return el;
  };

  for (const spec of elementSpecs) {
    if (Array.isArray(spec)) {
      const [id, tag, parentId, opts] = spec;
      const parent = parentId ? byId.get(parentId) || doc.body : doc.body;
      registerEl(id, tag, parent, opts);
    }
  }

  const localStore = createStorageMock();
  const sessionStore = createStorageMock();
  const historyCalls = [];
  const win = {
    location: { pathname: "/", search, hash: "" },
    history: {
      replaceState(state, title, url) {
        historyCalls.push({ state, title, url });
      },
    },
    confirm: confirmFn,
    prompt: promptFn,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      for (const fn of [...(winListeners.get(ev.type) || [])]) fn(ev);
    },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    requestAnimationFrame: (cb) => setTimeout(cb, 0),
    cancelAnimationFrame: (id) => clearTimeout(id),
    getComputedStyle: (el) => ({
      display: el.hidden ? "none" : "block",
      visibility: "visible",
    }),
  };

  globalThis.document = doc;
  globalThis.window = win;
  Object.defineProperty(globalThis, "navigator", {
    value: { cookieEnabled, clipboard: null },
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "localStorage", {
    value: localStore,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "sessionStorage", {
    value: sessionStore,
    configurable: true,
    writable: true,
  });
  globalThis.Option = function MockOption(text, value) {
    const opt = doc.createElement("option");
    opt.textContent = text;
    opt.value = value ?? text;
    return opt;
  };
  const bcChannels = new Map();
  globalThis.BroadcastChannel = class MockBroadcastChannel {
    constructor(name) {
      this.name = String(name);
      this.listeners = new Set();
      this.onmessage = null;
      this._closed = false;
      if (!bcChannels.has(this.name)) bcChannels.set(this.name, new Set());
      bcChannels.get(this.name).add(this);
    }
    addEventListener(type, fn) {
      if (type === "message" && typeof fn === "function") this.listeners.add(fn);
    }
    removeEventListener(type, fn) {
      if (type === "message") this.listeners.delete(fn);
    }
    postMessage(data) {
      if (this._closed) return;
      const peers = bcChannels.get(this.name);
      if (!peers) return;
      const cloned = structuredClone(data);
      for (const peer of peers) {
        if (peer === this || peer._closed) continue;
        const ev = { data: structuredClone(cloned) };
        if (typeof peer.onmessage === "function") peer.onmessage(ev);
        for (const fn of peer.listeners) fn(ev);
      }
    }
    close() {
      this._closed = true;
      bcChannels.get(this.name)?.delete(this);
    }
  };
  globalThis.EventSource = class MockEventSource {
    constructor(url) {
      this.url = url;
      this.listeners = new Map();
      this.onerror = null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    close() {}
  };

  return {
    doc,
    win,
    byId,
    registerEl,
    localStore,
    sessionStore,
    historyCalls,
    bcChannels,
    restore() {
      for (const chSet of bcChannels.values()) {
        for (const ch of [...chSet]) ch.close();
      }
      for (const [k, desc] of Object.entries(prevDescriptors)) {
        if (!desc) delete globalThis[k];
        else Object.defineProperty(globalThis, k, desc);
      }
    },
  };
}

import { refreshEls, els } from "../web/modules/dom.js";
import {
  createCodeBlockElement,
  extractThinkBlocks,
  renderInlineMarkdown,
  renderMarkdown,
} from "../web/modules/markdown.js";
import {
  applyIncrementalEvent,
  applyReasoningDelta,
  applyState,
  normalizeSession,
  normalizeSessionsList,
  normalizeState,
  registerStateCallbacks,
  resetStateCallbacksForTest,
  resetStateStoreForTest,
  store,
} from "../web/modules/state.js";
import {
  computeFlagsDiffState,
  getBaseUrlConfirmationState,
  getLlmKeyMeta,
  hasActiveLlmApiKey,
} from "../web/modules/flags.js";
import { getApparmorBannerState, getSecurityHint } from "../web/modules/security_hints.js";
import {
  apiGet,
  apiPost,
  buildApiError,
  buildApiHeaders,
  connectSSE,
  createSseFrameParser,
  fetchState,
  getAuthToken,
  getCsrfToken,
  initAuthToken,
  isCookielessMode,
  readJsonResponse,
  registerTransportCallbacks,
  resetTransportStateForTest,
  setCookielessMode,
  setMemoryAuthToken,
  startPolling,
  submitReauthToken,
  verifyCookieRejection,
} from "../web/modules/transport.js";
import {
  flushStreamingUpdates,
  handleAssistantDelta,
  handleReasoningDelta,
  registerMessageCallbacks,
  renderMessages,
} from "../web/modules/messages.js";
import {
  appendLogToLogsModal,
  closeModal,
  closeMobileSidebar,
  handleOverlayFocusTrap,
  initSidebarResponsiveness,
  isScopeModalDirty,
  openModal,
  openMobileSidebar,
  openScopeModal,
  renderLogsModal,
  resetModalStateForTest,
  syncScopeOriginalContent,
} from "../web/modules/modals.js";
import {
  buildExportFilename,
  filterSessions,
  registerSessionCallbacks,
  renderSessionsBadge,
  renderSessionsModal,
  resetSessionCallbacksForTest,
} from "../web/modules/sessions.js";
import {
  formatBytes,
  formatRuPlural,
  getToolCategory,
  initTheme,
  parseArguments,
  toggleTheme,
} from "../web/modules/utils.js";
import {
  renderAll,
  renderApprovalDock,
  renderAuthBanner,
  renderComposer,
  renderEmptyErrorBanner,
  renderFlags,
  renderHeader,
  renderHealth,
  renderMcpTools,
  renderPhaseBanner,
  renderScopeCard,
  renderSessionAndBudget,
  syncFlagsInputs,
} from "../web/modules/views.js";
import {
  bindEvents,
  collectFlagsPayload,
  handleBuildImage,
  handleCancelTurn,
  handleChatExport,
  handleComposerBypassClick,
  handleComposerSubmit,
  handleContinueTurn,
  handleDeleteSession,
  handleExportSession,
  handleGlobalKeydown,
  handleLlmKeyClear,
  handleLlmKeySave,
  handleLoadSession,
  handleNewChat,
  handleOpenSessionsModal,
  handleRefreshModels,
  handleRefreshSessions,
  handleRenameSession,
  handleRetryPrompt,
  handleSaveCurrentSession,
  handleSessionStart,
  switchDraftProvider,
} from "../web/modules/actions.js";
import {
  MAX_ARTIFACT_BYTES,
  run as runAssessmentChecks,
  utf8ByteLength,
} from "../web/assessment_checks.js";
import { toHtml, toSarif } from "../web/assessment_exports.js";
import {
  ACTIVE_SCENARIOS,
  API_CHECKS,
  DISALLOWED_CUSTOM_HEADERS,
  MAX_CHECKS,
  MAX_OUTCOMES,
  RETEST_SCENARIOS,
  applyAssessmentCatalog,
  buildAccessPayload,
  buildActivePayload,
  buildApiPayload,
  buildFindingDedupKey,
  cancelAssessment,
  checkedReport,
  getRetestScenario,
  initAssessmentPage,
  parseCustomHeadersInput,
  parseQueueDelayMs,
  parseScopeSections,
  prepareRetestForm,
  sanitizeNonSecretUrl,
  sarifFindings,
  sendAssessment,
  teardownAssessmentPageForTest,
} from "../web/assessment.js";
import {
  renderAssessmentReportView,
} from "../web/modules/assessment_renderers.js";
import {
  MAX_ASSETS,
  MAX_FINDINGS,
  MAX_REPORT_BYTES,
  findMatchingAsset,
  normalizeChatAssessmentEvent,
  parseOpenApiSpecRequest,
  readJsonFile,
  sanitizeNonSecretPath,
  sanitizeSpecSummary,
  stripSecretsFromCustomHeaders,
  stripSecretsFromRawRequest,
} from "../web/modules/assessment_helpers.js";
import {
  DEFAULT_STATE,
  MAX_LOGS,
  THEME_STORAGE_KEY,
  TOKEN_STORAGE_KEY,
  VALID_LLM_PROVIDERS,
  normalizeProvider,
} from "../web/modules/constants.js";

function installWorkbenchElements(env) {
  const specs = [
    ["app-shell", "div"],
    ["topbar", "header", "app-shell"],
    ["main-pane", "main", "app-shell"],
    ["sidebar", "aside", "app-shell"],
    ["sidebar-toggle-btn", "button", "topbar"],
    ["sidebar-close-btn", "button", "sidebar"],
    ["sidebar-backdrop", "div", "app-shell", { hidden: true }],
    ["header-phase-pill", "div", "topbar", { hidden: true }],
    ["header-phase-label", "span", "header-phase-pill"],
    ["header-phase-timer", "span", "header-phase-pill"],
    ["toggle-browser-btn", "button", "topbar", { attrs: { "aria-pressed": "false" } }],
    ["browser-badge", "span", "toggle-browser-btn", { hidden: true }],
    ["session-status-pill", "div", "topbar"],
    ["session-status-text", "span", "session-status-pill"],
    ["sse-indicator", "button", "topbar"],
    ["open-sessions-btn", "button", "topbar"],
    ["sessions-badge", "span", "open-sessions-btn", { hidden: true }],
    ["open-logs-btn", "button", "topbar"],
    ["logs-badge", "span", "open-logs-btn", { hidden: true }],
    ["theme-toggle-btn", "button", "topbar"],

    ["health-llm", "article", "sidebar"],
    ["health-llm-title", "span", "health-llm"],
    ["health-llm-badge", "span", "health-llm"],
    ["health-llm-model", "div", "health-llm"],
    ["health-llm-pills", "div", "health-llm", { hidden: true }],
    ["health-llm-key", "span", "health-llm-pills"],
    ["health-llm-detail", "div", "health-llm"],
    ["health-llm-focus-btn", "button", "health-llm", { hidden: true }],

    ["health-docker", "article", "sidebar"],
    ["health-docker-badge", "span", "health-docker"],
    ["health-docker-image", "span", "health-docker"],
    ["health-docker-apparmor", "span", "health-docker"],
    ["health-docker-detail", "div", "health-docker"],
    ["build-image-btn", "button", "health-docker"],
    ["build-image-btn-text", "span", "build-image-btn"],
    ["build-no-cache", "input", "health-docker", { type: "checkbox" }],

    ["llm-setup-details", "details", "sidebar"],
    ["llm-setup-summary", "span", "llm-setup-details"],
    ["flag-provider", "select", "llm-setup-details", { value: "aimlapi" }],
    ["flag-model", "input", "sidebar", { type: "text" }],
    ["flag-model-clear-btn", "button", "sidebar", { hidden: true }],
    ["llm-model-list", "datalist", "sidebar"],
    ["refresh-models-btn", "button", "sidebar"],
    ["llm-model-hint", "span", "sidebar"],
    ["llm-base-url-group", "div", "sidebar"],
    ["flag-base-url", "input", "llm-base-url-group", { type: "url" }],
    ["llm-key-section", "div", "sidebar"],
    ["llm-key-form", "form", "llm-key-section"],
    ["llm-key-status", "span", "llm-key-section"],
    ["llm-api-key-input", "input", "llm-key-form", { type: "password" }],
    ["llm-key-save-btn", "button", "llm-key-form"],
    ["llm-key-clear-btn", "button", "llm-key-form"],
    ["llm-key-required-hint", "div", "llm-key-section"],
    ["llm-restart-hint", "div", "sidebar", { hidden: true }],

    ["launch-flags-details", "details", "sidebar"],
    ["flags-dirty-badge", "span", "launch-flags-details", { hidden: true }],
    ["flag-network", "input", "sidebar", { type: "checkbox" }],
    ["flag-network-warning", "span", "sidebar", { hidden: true }],
    ["flag-login", "input", "sidebar", { type: "checkbox" }],
    ["flag-bypass", "input", "sidebar", { type: "checkbox" }],
    ["flag-bypass-warning", "div", "sidebar", { hidden: true }],
    ["flag-security", "select", "sidebar", { value: "auto" }],
    ["security-effective-hint", "span", "sidebar"],
    ["advanced-flags-details", "details", "sidebar"],
    ["flag-max-steps", "input", "advanced-flags-details", { type: "number" }],
    ["flag-read-timeout", "input", "advanced-flags-details", { type: "number" }],
    ["flag-max-tokens", "input", "advanced-flags-details", { type: "number" }],
    ["flag-history-limit", "input", "advanced-flags-details", { type: "number" }],
    ["flag-token-limit", "input", "advanced-flags-details", { type: "number" }],
    ["flag-temperature", "input", "advanced-flags-details", { type: "number" }],
    ["flag-host-network", "input", "advanced-flags-details", { type: "checkbox" }],
    ["flag-local-llm-uds", "input", "advanced-flags-details", { type: "checkbox" }],

    ["session-active-title", "div", "sidebar", { hidden: true }],
    ["session-start-btn", "button", "sidebar"],
    ["session-start-label", "span", "session-start-btn"],
    ["session-stop-btn", "button", "sidebar"],
    ["chat-new-btn", "button", "sidebar"],
    ["session-save-btn", "button", "sidebar", { disabled: true }],
    ["chat-export-btn", "button", "sidebar", { disabled: true }],
    ["session-last-error", "div", "sidebar", { hidden: true }],
    ["session-step-progress", "div", "sidebar", { hidden: true }],
    ["context-budget-pct", "span", "sidebar"],
    ["context-budget-bar", "div", "sidebar"],
    ["context-budget-fill", "div", "context-budget-bar"],
    ["context-budget-text", "div", "sidebar"],

    ["mcp-tools-details", "details", "sidebar"],
    ["tools-total-badge", "span", "mcp-tools-details"],
    ["mcp-tools-container", "div", "mcp-tools-details"],

    ["scope-dirty-badge", "span", "sidebar", { hidden: true }],
    ["scope-preview", "pre", "sidebar"],
    ["edit-scope-btn", "button", "sidebar"],
    ["scope-apply-new-btn", "button", "sidebar", { hidden: true }],

    ["auth-error-banner", "div", "main-pane", { hidden: true }],
    ["auth-error-detail", "span", "auth-error-banner"],
    ["reauth-form", "form", "auth-error-banner"],
    ["reauth-token-input", "input", "reauth-form", { type: "password" }],
    ["reauth-submit-btn", "button", "reauth-form"],

    ["phase-banner", "div", "main-pane", { hidden: true }],
    ["phase-banner-title", "strong", "phase-banner"],
    ["phase-banner-sub", "span", "phase-banner"],
    ["phase-banner-step", "span", "phase-banner", { hidden: true }],
    ["phase-banner-timer", "span", "phase-banner"],
    ["phase-return-browser-btn", "button", "phase-banner", { hidden: true }],
    ["cancel-turn-btn", "button", "phase-banner", { hidden: true }],

    ["browser-pane", "aside", "app-shell", { hidden: true, attrs: { class: "browser-pane" } }],
    ["browser-pane-status-text", "span", "browser-pane"],
    ["browser-pane-activity", "span", "browser-pane"],
    ["browser-takeover-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-hide-input-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-release-focus-btn", "button", "browser-pane"],
    ["browser-close-btn", "button", "browser-pane"],
    ["browser-viewport-wrap", "div", "browser-pane"],
    ["browser-canvas", "canvas", "browser-viewport-wrap", { attrs: { tabindex: "0" } }],
    ["browser-offline-overlay", "div", "browser-viewport-wrap"],
    ["browser-offline-title", "strong", "browser-offline-overlay"],
    ["browser-offline-sub", "p", "browser-offline-overlay"],
    ["browser-privacy-overlay", "div", "browser-viewport-wrap", { hidden: true }],
    ["browser-pane-hint", "span", "browser-pane"],
    ["browser-pane-resolution", "span", "browser-pane"],

    ["apparmor-banner", "div", "main-pane", { hidden: true }],
    ["apparmor-icon-info", "svg", "apparmor-banner"],
    ["apparmor-icon-warn", "svg", "apparmor-banner", { hidden: true }],
    ["apparmor-banner-title", "strong", "apparmor-banner"],
    ["apparmor-banner-cmd-row", "div", "apparmor-banner"],
    ["apparmor-cmd", "code", "apparmor-banner-cmd-row"],
    ["copy-apparmor-cmd-btn", "button", "apparmor-banner-cmd-row"],
    ["switch-unconfined-btn", "button", "apparmor-banner", { hidden: true }],
    ["recheck-apparmor-btn", "button", "apparmor-banner"],
    ["dismiss-apparmor-btn", "button", "apparmor-banner"],

    ["chat-scroll", "div", "main-pane"],
    ["empty-error-banner", "div", "main-pane", { hidden: true }],
    ["empty-error-text", "span", "empty-error-banner"],
    ["empty-error-logs-btn", "button", "empty-error-banner"],
    ["empty-error-dismiss", "button", "empty-error-banner"],
    ["empty-state", "section", "chat-scroll"],
    ["empty-status-hint", "p", "empty-state"],
    ["empty-readiness", "div", "empty-state"],
    ["readiness-key", "button", "empty-readiness"],
    ["readiness-key-text", "span", "readiness-key"],
    ["readiness-docker", "span", "empty-readiness"],
    ["readiness-docker-text", "span", "readiness-docker"],
    ["readiness-scope", "button", "empty-readiness"],
    ["readiness-scope-text", "span", "readiness-scope"],
    ["empty-start-btn", "button", "empty-state"],
    ["empty-build-btn", "button", "empty-state", { hidden: true }],
    ["empty-scope-btn", "button", "empty-state"],
    ["empty-prompts", "div", "empty-state"],
    ["empty-prompts-label", "span", "empty-prompts"],
    ["messages-list", "div", "chat-scroll", { hidden: true }],
    ["jump-to-bottom-btn", "button", "main-pane", { hidden: true }],

    ["approval-dock", "section", "main-pane", { hidden: true }],
    ["approval-category-badge", "span", "approval-dock"],
    ["approval-tool-name", "code", "approval-dock"],
    ["approval-network-warn", "span", "approval-dock", { hidden: true }],
    ["approval-highlights", "div", "approval-dock"],
    ["approval-json-details", "details", "approval-dock"],
    ["approval-args-json", "pre", "approval-json-details"],
    ["approve-no-btn", "button", "approval-dock"],
    ["approve-yes-btn", "button", "approval-dock"],

    ["composer-key-warning", "div", "main-pane", { hidden: true }],
    ["composer-key-warning-text", "span", "composer-key-warning"],
    ["composer-key-focus-btn", "button", "composer-key-warning"],
    ["composer-bypass-banner", "div", "main-pane", { hidden: true }],
    ["composer-bypass-disable-btn", "button", "composer-bypass-banner"],
    ["composer-form", "form", "main-pane"],
    ["composer-input", "textarea", "composer-form"],
    ["composer-bypass-btn", "button", "composer-form"],
    ["composer-bypass-text", "span", "composer-bypass-btn"],
    ["composer-new-btn", "button", "composer-form"],
    ["composer-send-btn", "button", "composer-form"],

    ["scope-modal", "div", null, { hidden: true }],
    ["scope-editor-textarea", "textarea", "scope-modal"],
    ["scope-editor-stats", "span", "scope-modal"],
    ["scope-save-btn", "button", "scope-modal"],

    ["logs-modal", "div", null, { hidden: true }],
    ["logs-build-status", "p", "logs-modal"],
    ["logs-filter-bar", "div", "logs-modal"],
    ["logs-autoscroll", "input", "logs-modal", { type: "checkbox", checked: true }],
    ["logs-copy-btn", "button", "logs-modal"],
    ["logs-stream", "div", "logs-modal"],

    ["sessions-modal", "div", null, { hidden: true }],
    ["sessions-modal-subtitle", "p", "sessions-modal"],
    ["sessions-search-input", "input", "sessions-modal", { type: "text" }],
    ["sessions-search-clear-btn", "button", "sessions-modal", { hidden: true }],
    ["sessions-save-current-btn", "button", "sessions-modal"],
    ["sessions-new-chat-btn", "button", "sessions-modal"],
    ["sessions-empty", "div", "sessions-modal", { hidden: true }],
    ["sessions-list", "div", "sessions-modal"],
  ];
  for (const [id, tag, parentId, opts = {}] of specs) {
    const parent = parentId ? env.byId.get(parentId) || env.doc.body : env.doc.body;
    env.registerEl(id, tag, parent, opts);
  }
  const emptySpan = env.doc.createElement("span");
  emptySpan.textContent = "Запустить сессию";
  env.byId.get("empty-start-btn").appendChild(emptySpan);
  const sseSpan = env.doc.createElement("span");
  sseSpan.className = "sse-text";
  env.byId.get("sse-indicator").appendChild(sseSpan);
  refreshEls();
}

function installAssessmentDom(env) {
  const ids = [
    ["assessment-theme-toggle", "button"],
    ["assessment-auth-banner", "section", { hidden: true }],
    ["assessment-auth-title", "strong", {}, "assessment-auth-banner"],
    ["assessment-auth-detail", "p", {}, "assessment-auth-banner"],
    ["assessment-reauth-form", "form", {}, "assessment-auth-banner"],
    ["assessment-reauth-token-input", "input", { type: "password" }, "assessment-reauth-form"],
    ["assessment-reauth-submit", "button", {}, "assessment-reauth-form"],
    ["assessment-open-report", "button"],
    ["assessment-report-file", "input", { type: "file" }],
    ["assessment-export", "button"],
    ["assessment-export-sarif", "button"],
    ["assessment-export-html", "button"],
    ["assessment-reset-draft", "button"],
    ["assessment-report-message", "p"],
    ["assessment-sync-message", "p"],
    ["assessment-scope-viewer", "details"],
    ["assessment-scope-refresh", "button", {}, "assessment-scope-viewer"],
    ["assessment-scope-dirty-hint", "span", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-viewer-message", "p", {}, "assessment-scope-viewer"],
    ["assessment-scope-targets", "ul", {}, "assessment-scope-viewer"],
    ["assessment-scope-mutations-wrap", "div", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-mutations", "ul", {}, "assessment-scope-mutations-wrap"],
    ["assessment-scope-private-wrap", "div", { hidden: true }, "assessment-scope-viewer"],
    ["assessment-scope-private", "ul", {}, "assessment-scope-private-wrap"],
    ["assessment-scope-raw", "pre", {}, "assessment-scope-viewer"],
    ["assessment-credentials-panel", "section"],
    ["assessment-profiles-status", "span", {}, "assessment-credentials-panel"],
    ["assessment-clear-secrets", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-role", "select", { value: "admin" }, "assessment-credentials-panel"],
    ["assessment-profile-auth", "input", { type: "password" }, "assessment-credentials-panel"],
    ["assessment-profile-cookie", "input", { type: "password" }, "assessment-credentials-panel"],
    ["assessment-profile-save", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-single", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-owner", "button", {}, "assessment-credentials-panel"],
    ["assessment-profile-apply-other", "button", {}, "assessment-credentials-panel"],
    ["assessment-auto-clear-secrets", "input", { type: "checkbox" }, "assessment-credentials-panel"],
    ["assessment-profile-message", "p", {}, "assessment-credentials-panel"],
    ["assessment-openapi-panel", "details"],
    ["assessment-openapi-spec", "textarea", {}, "assessment-openapi-panel"],
    ["assessment-openapi-file", "input", { type: "file" }, "assessment-openapi-panel"],
    ["assessment-openapi-url", "input", { type: "url" }, "assessment-openapi-panel"],
    ["assessment-openapi-base-url", "input", { type: "url" }, "assessment-openapi-panel"],
    ["assessment-openapi-parse", "button", {}, "assessment-openapi-panel"],
    ["assessment-openapi-message", "p", {}, "assessment-openapi-panel"],
    ["assessment-openapi-results", "div", { hidden: true }, "assessment-openapi-panel"],
    ["assessment-openapi-endpoint", "select", {}, "assessment-openapi-results"],
    ["assessment-openapi-endpoint-info", "p", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-api", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-active", "button", {}, "assessment-openapi-results"],
    ["assessment-openapi-fill-access", "button", {}, "assessment-openapi-results"],
    ["assessment-asset-form", "form"],
    ["assessment-asset-name", "input", { type: "text" }, "assessment-asset-form"],
    ["assessment-asset-scope", "textarea", {}, "assessment-asset-form"],
    ["assessment-asset", "select"],
    ["assessment-rename-asset", "button"],
    ["assessment-delete-asset", "button"],
    ["assessment-scope-note", "p"],
    ["assessment-scope-message", "p"],
    ["assessment-check-form", "form"],
    ["assessment-check-fields", "fieldset", {}, "assessment-check-form"],
    ["assessment-kind", "select", { value: "http" }, "assessment-check-fields"],
    ["assessment-format", "p", {}, "assessment-check-fields"],
    ["assessment-artifact", "textarea", {}, "assessment-check-fields"],
    ["assessment-artifact-file", "input", { type: "file" }, "assessment-check-fields"],
    ["assessment-check-message", "p"],
    ["assessment-active-form", "form"],
    ["assessment-active-fields", "fieldset", {}, "assessment-active-form"],
    ["assessment-active-url", "input", { type: "url" }, "assessment-active-fields"],
    ["assessment-active-parameter", "input", { type: "text" }, "assessment-active-fields"],
    ["assessment-active-method", "select", { value: "GET:query" }, "assessment-active-fields"],
    ["assessment-active-body", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-raw", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-authorization", "input", { type: "password" }, "assessment-active-fields"],
    ["assessment-active-cookie", "input", { type: "password" }, "assessment-active-fields"],
    ["assessment-active-delay", "input", { type: "number", value: "250" }, "assessment-active-fields"],
    ["assessment-active-queue", "textarea", {}, "assessment-active-fields"],
    ["assessment-active-start-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-pause-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-resume-queue", "button", {}, "assessment-active-fields"],
    ["assessment-active-cancel", "button", { type: "button", disabled: true }, "assessment-active-fields"],
    ["assessment-active-cancel-queue", "button", { disabled: true }, "assessment-active-fields"],
    ["assessment-active-message", "p"],
    ["assessment-active-results", "ol"],
    ["assessment-access-form", "form"],
    ["assessment-access-fields", "fieldset", {}, "assessment-access-form"],
    ["assessment-access-kind", "select", { value: "object" }, "assessment-access-fields"],
    ["assessment-access-method", "select", { value: "GET" }, "assessment-access-fields"],
    ["assessment-access-url", "input", { type: "url" }, "assessment-access-fields"],
    ["assessment-access-other-url", "input", { type: "url" }, "assessment-access-fields"],
    ["assessment-access-body", "textarea", {}, "assessment-access-fields"],
    ["assessment-access-raw", "textarea", {}, "assessment-access-fields"],
    ["assessment-access-owner-auth", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-owner-cookie", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-other-auth", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-other-cookie", "input", { type: "password" }, "assessment-access-fields"],
    ["assessment-access-include-unauth", "input", { type: "checkbox" }, "assessment-access-fields"],
    ["assessment-access-delay", "input", { type: "number", value: "250" }, "assessment-access-fields"],
    ["assessment-access-cancel", "button", { type: "button", disabled: true }, "assessment-access-fields"],
    ["assessment-access-message", "p"],
    ["assessment-access-results", "ol"],
    ["assessment-api-form", "form"],
    ["assessment-api-fields", "fieldset", {}, "assessment-api-form"],
    ["assessment-api-url", "input", { type: "url" }, "assessment-api-fields"],
    ["assessment-api-method", "select", { value: "GET" }, "assessment-api-fields"],
    ["assessment-api-authorization", "input", { type: "password" }, "assessment-api-fields"],
    ["assessment-api-cookie", "input", { type: "password" }, "assessment-api-fields"],
    ["assessment-api-headers", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-raw", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-checks-box", "fieldset", {}, "assessment-api-fields"],
    ["assessment-api-hints", "p", {}, "assessment-api-fields"],
    ["assessment-api-json-body", "textarea", {}, "assessment-api-fields"],
    ["assessment-api-field", "input", { type: "text" }, "assessment-api-fields"],
    ["assessment-api-readback-url", "input", { type: "url" }, "assessment-api-fields"],
    ["assessment-api-delay", "input", { type: "number", value: "250" }, "assessment-api-fields"],
    ["assessment-api-cancel", "button", { type: "button", disabled: true }, "assessment-api-fields"],
    ["assessment-api-message", "p"],
    ["assessment-api-results", "ol"],
    ["assessment-import", "button"],
    ["assessment-sarif-file", "input", { type: "file" }],
    ["assessment-import-message", "p"],
    ["assessment-manual", "details"],
    ["assessment-finding-form", "form", {}, "assessment-manual"],
    ["assessment-finding-title", "input", {}, "assessment-finding-form"],
    ["assessment-finding-severity", "select", { value: "medium" }, "assessment-finding-form"],
    ["assessment-finding-owasp", "select", { value: "" }, "assessment-finding-form"],
    ["assessment-finding-cwe", "input", { type: "text" }, "assessment-finding-form"],
    ["assessment-finding-evidence", "textarea", {}, "assessment-finding-form"],
    ["assessment-finding-recommendation", "textarea", {}, "assessment-finding-form"],
    ["assessment-manual-message", "p"],
    ["assessment-severity-bar", "div"],
    ["assessment-severity-summary", "div"],
    ["assessment-severity-filter", "select", { value: "all" }],
    ["assessment-owasp-filter", "select", { value: "all" }],
    ["assessment-source-filter", "select", { value: "all" }],
    ["assessment-status-filter", "select", { value: "all" }],
    ["assessment-findings-empty", "p"],
    ["assessment-findings", "ol"],
    ["assessment-history-empty", "p"],
    ["assessment-history", "ol"],
  ];
  for (const [id, tag, opts = {}, parentId = null] of ids) {
    const parent = parentId ? env.byId.get(parentId) || env.doc.body : env.doc.body;
    env.registerEl(id, tag, parent, opts);
  }

  const activeFields = env.byId.get("assessment-active-fields");
  const activeSubmit = env.doc.createElement("button");
  activeSubmit.type = "submit";
  activeFields.appendChild(activeSubmit);

  for (const scenario of [
    "headers",
    "cors",
    "reflection",
    "redirect",
    "sql_error",
    "header_injection",
    "template",
    "trace",
  ]) {
    const cb = env.doc.createElement("input");
    cb.type = "checkbox";
    cb.name = "scenario";
    cb.setAttribute("name", "scenario");
    cb.value = scenario;
    cb.checked = scenario === "headers";
    activeFields.appendChild(cb);
  }

  const accessSubmit = env.doc.createElement("button");
  accessSubmit.type = "submit";
  env.byId.get("assessment-access-fields").appendChild(accessSubmit);

  const activeMethodSelect = env.byId.get("assessment-active-method");
  for (const val of [
    "GET:query",
    "POST:form",
    "POST:json",
    "PUT:form",
    "PUT:json",
    "PATCH:form",
    "PATCH:json",
    "DELETE:query",
    "DELETE:json",
  ]) {
    activeMethodSelect.appendChild(new globalThis.Option(val, val));
  }

  const apiChecksBox = env.byId.get("assessment-api-checks-box");
  const apiFields = env.byId.get("assessment-api-fields");
  const apiSubmit = env.doc.createElement("button");
  apiSubmit.type = "submit";
  apiFields.appendChild(apiSubmit);
  for (const apiCheck of [
    "json_exposure",
    "graphql_schema",
    "jwt_none",
    "nosql_operator",
    "mass_assignment",
    "rate_limit",
    "ssrf_probe",
    "openapi_inventory",
  ]) {
    const cb = env.doc.createElement("input");
    cb.type = "checkbox";
    cb.name = "api-check";
    cb.setAttribute("name", "api-check");
    cb.value = apiCheck;
    apiChecksBox.appendChild(cb);
  }
}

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

  it("enriches SARIF rule descriptors/check history and escapes all P2 HTML fields against XSS", () => {
    const report = {
      assets: [{ id: "a1", name: "https://api.example.org", scope: "scoped <b>api</b>" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          status: "open",
          title: "BOPLA <svg onload=alert(1)>",
          evidence: "PATCH /api/users: role accepted",
          recommendation: "Allowlist fields",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "PATCH",
          target_url: "https://user:pass@api.example.org/api/users?token=secret123&page=1",
        },
        {
          id: "f2",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          status: "verified",
          title: "BOPLA duplicate rule",
          evidence: "PUT /api/profile",
          recommendation: "Allowlist fields",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "PUT",
          target_url: "https://api.example.org/api/profile",
        },
        {
          id: "f3",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          status: "open",
          title: "Manual XSS tag check",
          evidence: "Manual note",
          recommendation: "Fix",
          owasp_api: 'API8:2023<img src=x onerror="alert(2)">',
          cwe: "CWE-79<script>bad()</script>",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:30:00.000Z",
          count: 1,
          method: "PATCH",
          summary: "https://api.example.org/api/users; <script>bad</script>",
          spec_summary: {
            title: "Shop <script>API</script>",
            api_version: "1.0",
            endpoint_count: 4,
          },
          comparison: [
            {
              role: "<owner>",
              method: "GET",
              url: "https://api.example.org/api/orders/1?api_key=leak",
              status: 200,
              bytes: 64,
              sha256: "abcdef1234567890",
            },
          ],
          outcomes: [
            {
              scenario: "mass_assignment",
              status: "clear",
              detail: "Поля отклонены <img src=x onerror=alert(3)>",
              diagnostics: {
                method: "PATCH",
                path: "/api/users?<script>=1",
                status: 400,
                content_type: "application/json<script>",
                bytes: 48,
                duration_ms: 12,
                owasp_api: "API3:2023",
                cwe: "CWE-915",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 120,
                  probe_status: 400,
                  probe_bytes: 48,
                  added_keys: ["<xss_key>"],
                  removed_keys: ["old_key"],
                  changed_keys: ["status"],
                },
              },
            },
          ],
        },
      ],
    };

    const sarif = toSarif(report);
    const rules = sarif.runs[0].tool.driver.rules;
    assert.equal(rules.length, 2);
    assert.equal(rules[0].id, "api.mass-assignment");
    assert.equal(rules[0].shortDescription.text, "BOPLA <svg onload=alert(1)>");
    assert.deepEqual(rules[0].properties.tags, ["API3:2023", "CWE-915"]);

    const res0 = sarif.runs[0].results[0];
    assert.equal(res0.properties.owasp_api, "API3:2023");
    assert.equal(res0.properties.cwe, "CWE-915");
    assert.equal(res0.properties.source, "active");
    assert.equal(res0.properties.method, "PATCH");
    assert.equal(res0.properties.status, "open");
    assert.equal(res0.properties.target_url, "https://api.example.org/api/users?token=%5BREDACTED%5D&page=1");
    assert.equal(JSON.stringify(sarif).includes("secret123"), false);
    assert.equal(JSON.stringify(sarif).includes("user:pass"), false);

    assert.equal(sarif.runs[0].properties.checkCount, 1);
    assert.equal(sarif.runs[0].properties.findingCount, 3);
    assert.equal(sarif.runs[0].properties.checks[0].method, "PATCH");
    assert.equal(sarif.runs[0].properties.checks[0].outcomes[0].diagnostics.status, 400);
    assert.equal(sarif.runs[0].properties.checks[0].comparison[0].url, "https://api.example.org/api/orders/1?api_key=%5BREDACTED%5D");

    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.match(html, /Активов: 1 · Находок: 3 · Проверок: 1/);
    assert.match(html, /По критичности:/);
    assert.ok(html.includes("История проверок (1)"));
    assert.equal(html.includes("2026-12-06T12:00:00.000Z"), false);
    assert.ok(html.includes("API3:2023"));
    assert.ok(html.includes("CWE-915"));
    assert.ok(html.includes("Поля отклонены"));
    assert.ok(html.includes("12 мс"));
    assert.ok(html.includes("48 Б"));
    assert.ok(html.includes("abcdef123456"));
    // XSS payload must never appear unescaped in HTML output
    assert.ok(!html.includes("<script>"));
    assert.ok(!html.includes("<svg"));
    assert.ok(!html.includes("<img"));
    assert.ok(!html.includes("<owner>"));
    assert.ok(!html.includes("<xss_key>"));
    assert.ok(html.includes("&lt;svg onload=alert(1)&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;"));
    assert.ok(html.includes("&lt;script&gt;bad()&lt;/script&gt;"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(3)&gt;"));
    assert.ok(html.includes("&lt;xss_key&gt;"));
    assert.ok(!html.includes("secret123"));
    assert.ok(!html.includes("api_key=leak"));
  });

  it("toSarif handles null/malformed reports, consistent UNKNOWN rule fallback, locations, partialFingerprints, and sarifFindings round-trip", () => {
    const emptySarif = toSarif(null);
    assert.equal(emptySarif.version, "2.1.0");
    assert.deepEqual(emptySarif.runs[0].tool.driver.rules, []);
    assert.deepEqual(emptySarif.runs[0].results, []);
    assert.equal(emptySarif.runs[0].properties.checkCount, 0);
    assert.equal(emptySarif.runs[0].properties.findingCount, 0);

    const malformed = {
      version: 1,
      assets: [{ id: "a1", name: "https://api.example.org", scope: "" }],
      findings: [
        null,
        "not-an-object",
        {
          id: "f-min",
          assetId: "a1",
          source: "active",
          rule: "   ",
          severity: "high",
          title: "",
          evidence: "",
          recommendation: "Enforce strict auth checks",
          target_url: "https://api.example.org/v1/admin?token=secret-tok&role=admin",
          method: "post",
          status: "open",
        },
      ],
      checks: [],
    };
    const sarif = toSarif(malformed);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
    assert.equal(sarif.runs[0].tool.driver.rules[0].id, "UNKNOWN");
    assert.equal(sarif.runs[0].results.length, 1);

    const res = sarif.runs[0].results[0];
    assert.equal(res.ruleId, "UNKNOWN");
    assert.equal(res.level, "error");
    assert.equal(res.message.text.includes("undefined"), false);
    assert.equal(res.locations[0].physicalLocation.artifactLocation.uri, "https://api.example.org/v1/admin?token=%5BREDACTED%5D&role=admin");
    assert.equal(res.locations[0].logicalLocations[0].name, "https://api.example.org");
    assert.equal(res.locations[0].logicalLocations[0].kind, "asset");
    assert.ok(typeof res.partialFingerprints?.["qwenAssessment/v1"] === "string" && res.partialFingerprints["qwenAssessment/v1"].length > 0);
    assert.equal(res.properties.severity, "high");

    const parsed = sarifFindings(sarif);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].rule, "UNKNOWN");
    assert.equal(parsed[0].severity, "high");
    assert.equal(parsed[0].recommendation, "Enforce strict auth checks");
    assert.equal(parsed[0].method, "POST");
    assert.equal(parsed[0].target_url, "https://api.example.org/v1/admin?token=%5BREDACTED%5D&role=admin");
  });

  it("blocks javascript: and data: URLs across toSarif and toHtml exports", () => {
    const report = {
      assets: [{ id: "a1", name: "javascript:alert(1)", scope: "scope" }],
      findings: [
        {
          id: "f-js",
          assetId: "a1",
          source: "active",
          rule: "active.redirect",
          severity: "high",
          status: "open",
          title: "Open Redirect",
          evidence: "Dangerous Location header",
          recommendation: "Validate redirect URI",
          target_url: "javascript:alert(2)",
        },
        {
          id: "f-data",
          assetId: "a1",
          source: "active",
          rule: "active.reflection",
          severity: "medium",
          status: "open",
          title: "Data URI",
          evidence: "payload",
          recommendation: "Reject data:",
          target_url: "data:text/html,<script>alert(3)</script>",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
          comparison: [
            { role: "owner", method: "GET", url: "javascript:alert(4)", status: 200, bytes: 10, sha256: "abc" },
          ],
          spec_summary: {
            format: "openapi3",
            server_urls: ["javascript:alert(5)", "https://api.example.org/v1?token=secret99"],
          },
          outcomes: [],
        },
      ],
    };

    const sarif = toSarif(report);
    const resJs = sarif.runs[0].results[0];
    const resData = sarif.runs[0].results[1];
    assert.equal(resJs.properties.target_url, undefined);
    assert.equal(resData.properties.target_url, undefined);
    assert.ok(resJs.locations[0].physicalLocation.artifactLocation.uri.startsWith("asset://"));
    assert.ok(resData.locations[0].physicalLocation.artifactLocation.uri.startsWith("asset://"));
    assert.equal(sarif.runs[0].properties.checks[0].comparison[0].url, undefined);
    assert.deepEqual(
      sarif.runs[0].properties.checks[0].spec_summary.server_urls,
      ["https://api.example.org/v1?token=%5BREDACTED%5D"]
    );
    const sarifJson = JSON.stringify(sarif);
    assert.equal(sarifJson.includes("secret99"), false);

    const html = toHtml(report);
    assert.match(html, /default-src 'none'/);
    assert.equal(html.includes("<a "), false);
    assert.equal(html.includes("href="), false);
    assert.equal(html.includes("javascript:alert(2)"), false);
    assert.equal(html.includes("javascript:alert(4)"), false);
    assert.equal(html.includes("javascript:alert(5)"), false);
    assert.equal(html.includes("data:text/html"), false);
    assert.equal(html.includes("<script"), false);
    assert.equal(html.includes("secret99"), false);
  });
});

describe("markdown.js", () => {
  let domEnv;

  beforeEach(() => {
    domEnv = installMockDom();
  });

  afterEach(() => {
    domEnv.restore();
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

  it("extractThinkBlocks folds closed/unclosed <think> tags while ignoring code spans and fences", () => {
    const basic = extractThinkBlocks("<think>step 1\nstep 2</think>\n\nFinal answer");
    assert.equal(basic.reasoning, "step 1\nstep 2");
    assert.equal(basic.content, "Final answer");
    assert.equal(basic.isThinkingOpen, false);

    const open = extractThinkBlocks("<think>still reasoning...");
    assert.equal(open.reasoning, "still reasoning...");
    assert.equal(open.content, "");
    assert.equal(open.isThinkingOpen, true);

    const codeOnly = extractThinkBlocks(
      "Use `<think>inline</think>` and:\n```xml\n<think>fenced</think>\n```\nDone"
    );
    assert.equal(codeOnly.reasoning, "");
    assert.match(codeOnly.content, /<think>inline<\/think>/);
    assert.match(codeOnly.content, /<think>fenced<\/think>/);
    assert.equal(codeOnly.isThinkingOpen, false);

    const notThink = extractThinkBlocks("<thinking>stay</thinking>");
    assert.equal(notThink.reasoning, "");
    assert.equal(notThink.content, "<thinking>stay</thinking>");

    const xss = extractThinkBlocks("<think><script>alert(1)</script></think>\n<img src=x onerror=alert(2)>");
    assert.equal(xss.reasoning, "<script>alert(1)</script>");
    const rendered = renderMarkdown(xss.content);
    assert.equal(rendered.querySelectorAll("img").length, 0);
    assert.ok(rendered.textContent.includes("<img src=x onerror=alert(2)>"));
  });
});

describe("state.js, flags.js & security_hints.js", () => {
  beforeEach(() => {
    resetStateCallbacksForTest();
    resetStateStoreForTest();
  });

  afterEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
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
    assert.equal(store.state.session.history_limit, 768000);

    const stale = applyState({ state_seq: 4, session: { status: "stopped" } });
    assert.equal(stale, false);
    assert.equal(store.state.session.status, "running");
  });

  it("applyIncrementalEvent updates health, scope, and reconciles active streaming message", () => {
    applyState({
      state_seq: 10,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "__stream_active__", role: "assistant", content: "par", streaming: true }],
    });

    assert.equal(
      applyIncrementalEvent("scope", { state_seq: 11, scope: { content: "example.com" } }),
      true
    );
    assert.equal(store.state.scope.content, "example.com");

    assert.equal(
      applyIncrementalEvent("message", {
        state_seq: 12,
        message: { id: "m-1", role: "assistant", content: "partial final", streaming: false },
        session: { status: "running", phase: "idle" },
      }),
      true
    );
    assert.equal(store.state.messages.length, 1);
    assert.equal(store.state.messages[0].id, "m-1");
    assert.equal(store.state.messages[0].content, "partial final");
    assert.equal(store.state.session.phase, "idle");
  });

  it("applyIncrementalEvent tracks assessment_started and assessment_finished events", () => {
    const seenEvents = [];
    registerStateCallbacks({
      onAssessmentEvent: (evName, payload) => seenEvents.push({ evName, payload }),
    });
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        run_id: "run-1",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/items",
        status: "running",
      }),
      true
    );
    assert.equal(store.activeAssessment?.run_id, "run-1");

    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        run_id: "run-1",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/items",
        results: [{ scenario: "jwt_none", status: "inconclusive", detail: "HTTP 401" }],
        findings: [],
        requests: 1,
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment, null);
    assert.equal(store.lastAssessmentEvent?.event, "assessment_finished");
    assert.equal(seenEvents.length, 2);
  });

  it("applyIncrementalEvent enforces monotonic lastAssessmentSeq independently of lastStateSeq and clears on mismatched or missing run_id", () => {
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        state_seq: 10,
        run_id: "run-10",
        source: "chat",
        mode: "api",
        url: "https://staging.example.org/api/orders",
        status: "running",
      }),
      true
    );
    assert.equal(store.lastAssessmentSeq, 10);
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // Stale assessment event with smaller state_seq is rejected
    assert.equal(
      applyIncrementalEvent("assessment_started", {
        state_seq: 9,
        run_id: "run-9",
        source: "chat",
        mode: "http",
        url: "https://staging.example.org/stale",
        status: "running",
      }),
      false
    );
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // Independent chat state_seq below lastAssessmentSeq is still accepted
    assert.equal(
      applyState({
        state_seq: 5,
        session: { status: "running", phase: "running_tool" },
        messages: [],
      }),
      true
    );
    assert.equal(store.lastStateSeq, 5);

    // assessment_finished for a different run_id must not clear activeAssessment for run-10
    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        state_seq: 11,
        run_id: "other-run",
        source: "chat",
        mode: "api",
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment?.run_id, "run-10");

    // assessment_finished without run_id clears activeAssessment cleanly
    assert.equal(
      applyIncrementalEvent("assessment_finished", {
        state_seq: 12,
        source: "chat",
        mode: "api",
        status: "completed",
      }),
      true
    );
    assert.equal(store.activeAssessment, null);
  });

  it("preserveActiveStreamDeltas keeps longer active streamed content across stale snapshot polls", () => {
    applyState({
      state_seq: 1,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "m-stream", role: "assistant", content: "Hello world longer delta", streaming: true }],
    });

    const applied = applyState({
      state_seq: 2,
      session: { status: "running", phase: "streaming" },
      messages: [{ id: "m-stream", role: "assistant", content: "Hello", streaming: true }],
    });
    assert.equal(applied, true);
    assert.equal(store.state.messages[0].content, "Hello world longer delta");
    assert.ok(store.pendingStreamMessageIds.has("m-stream"));
  });

  it("getBaseUrlConfirmationState distinguishes default, server, and custom URLs", () => {
    applyState({
      state_seq: 1,
      session: {
        status: "stopped",
        flags: { provider: "openai", base_url: "https://server.local/v1" },
      },
    });

    assert.equal(getBaseUrlConfirmationState("aimlapi", "").isConfirmed, true);
    const def = getBaseUrlConfirmationState("aimlapi", "https://api.aimlapi.com/v1/");
    assert.equal(def.isDefaultUrl, true);
    assert.equal(def.isCustomUrl, false);
    assert.equal(def.isConfirmed, true);

    const defOpenAi = getBaseUrlConfirmationState("openai", "https://api.openai.com/v1");
    assert.equal(defOpenAi.isDefaultUrl, true);
    assert.equal(defOpenAi.isConfirmed, true);

    const srv = getBaseUrlConfirmationState("openai", "https://server.local/v1/");
    assert.equal(srv.isServerUrl, true);
    assert.equal(srv.isConfirmed, true);

    const custom = getBaseUrlConfirmationState("openai", "https://custom.local/v1");
    assert.equal(custom.isCustomUrl, true);
    assert.equal(custom.isConfirmed, false);

    store.confirmedBaseUrls.add(custom.cacheKey);
    assert.equal(getBaseUrlConfirmationState("openai", "https://custom.local/v1").isConfirmed, true);
  });

  it("computeFlagsDiffState, getLlmKeyMeta, hasActiveLlmApiKey, and security_hints enforce API-key-only aimlapi/openai defaults", () => {
    assert.deepEqual(VALID_LLM_PROVIDERS, ["aimlapi", "openai"]);
    assert.equal(DEFAULT_STATE.session.flags.provider, "aimlapi");
    assert.equal(DEFAULT_STATE.session.history_limit, 768000);
    assert.equal(DEFAULT_STATE.health.llm.provider, "aimlapi");
    assert.equal(DEFAULT_STATE.health.llm.model, "aimlapi/qwen4-35b-a3b-uncensored");
    assert.equal(DEFAULT_STATE.health.llm.url, "https://api.aimlapi.com/v1");
    assert.equal(normalizeProvider("unknown-provider"), "aimlapi");

    const diff = computeFlagsDiffState(
      { provider: "aimlapi", model: "m1", base_url: "", network: true, security: "auto" },
      { provider: "openai", model: "m1", base_url: "", network: true, security: "auto" }
    );
    assert.equal(diff.isLlmDiff, true);
    assert.equal(diff.isContainerDiff, false);

    const keyMetaMissingOpenAi = getLlmKeyMeta(
      {
        provider: "aimlapi",
        api_keys_set: { aimlapi: true, openai: false },
        key_sources: { aimlapi: "session", openai: "none" },
      },
      "openai"
    );
    assert.equal(keyMetaMissingOpenAi.isSet, false);
    assert.equal(keyMetaMissingOpenAi.keySource, "none");
    assert.equal(keyMetaMissingOpenAi.badgeCls, "badge badge-amber");
    assert.equal(keyMetaMissingOpenAi.pillCls, "mini-pill is-warn");

    const keyMetaMissingAiml = getLlmKeyMeta(
      {
        provider: "aimlapi",
        api_key_set: false,
        key_source: "none",
      },
      "aimlapi"
    );
    assert.equal(keyMetaMissingAiml.isSet, false);
    assert.equal(keyMetaMissingAiml.badgeCls, "badge badge-amber");

    assert.equal(
      hasActiveLlmApiKey({
        session: { flags: { provider: "openai" } },
        health: { llm: { provider: "openai", api_key_set: false } },
      }),
      false
    );
    assert.equal(
      hasActiveLlmApiKey({
        session: { flags: { provider: "openai" } },
        health: { llm: { provider: "openai", api_key_set: true } },
      }),
      true
    );

    const hint = getSecurityHint("auto", { ok: true, image_exists: true, apparmor_loaded: false });
    assert.equal(hint.cls, "is-info");
    const banner = getApparmorBannerState(
      { ok: true, image_exists: true, apparmor_loaded: false, apparmor_restrict_userns: true },
      "apparmor"
    );
    assert.equal(banner.visible, true);
    assert.equal(banner.variant, "warn");
  });

  it("supports Wave 3 advanced LLM flags, reasoning_delta state, and step progress reconciliation", () => {
    assert.equal(MAX_LOGS, 4000);
    assert.equal(DEFAULT_STATE.session.flags.host_network, false);
    assert.equal(DEFAULT_STATE.session.flags.local_llm_uds, false);
    for (const k of ["max_steps", "read_timeout", "max_tokens", "history_limit", "token_limit", "temperature"]) {
      assert.equal(DEFAULT_STATE.session.flags[k], null);
    }

    // 0 temperature differs from null and is preserved on normalizeSession
    const diffTemp = computeFlagsDiffState(
      { ...DEFAULT_STATE.session.flags, temperature: 0 },
      { ...DEFAULT_STATE.session.flags, temperature: null }
    );
    assert.equal(diffTemp.isLlmDiff, true);
    assert.equal(diffTemp.isContainerDiff, false);

    const diffNet = computeFlagsDiffState(
      { ...DEFAULT_STATE.session.flags, local_llm_uds: true },
      { ...DEFAULT_STATE.session.flags, local_llm_uds: false }
    );
    assert.equal(diffNet.isLlmDiff, false);
    assert.equal(diffNet.isContainerDiff, true);

    applyState({
      state_seq: 10,
      session: {
        status: "running",
        phase: "thinking",
        step: 2,
        max_steps: 300,
        flags: { ...DEFAULT_STATE.session.flags, temperature: 0 },
      },
      messages: [],
    });
    assert.equal(store.draftFlags.temperature, 0);
    assert.equal(store.state.session.step, 2);

    // applyReasoningDelta appends reasoning without overwriting streaming phase
    let recoveredCount = 0;
    registerStateCallbacks({ onStreamRecovered: () => (recoveredCount += 1) });
    const r1 = applyReasoningDelta({ id: "r-1", delta: "First ", state_seq: 11 });
    assert.equal(r1.applied, true);
    assert.equal(store.state.session.phase, "thinking");
    assert.equal(store.state.messages[0].reasoning, "First ");
    assert.equal(applyReasoningDelta({ id: "r-1", delta: "stale", state_seq: 10 }).applied, false);
    applyReasoningDelta({ id: "r-1", delta: "thought", state_seq: 12 });
    assert.equal(store.state.messages[0].reasoning, "First thought");
    assert.equal(recoveredCount, 2);

    // session_status with phase === "thinking" preserves streaming reasoning message
    applyIncrementalEvent("session_status", {
      state_seq: 13,
      session: { status: "running", phase: "thinking", step: 3, max_steps: 300 },
    });
    assert.equal(store.state.messages[0].streaming, true);
    assert.equal(store.state.session.step, 3);

    // Stale snapshot poll preserves longer active reasoning delta even when content is empty
    applyState({
      state_seq: 14,
      session: { status: "running", phase: "thinking", step: 3, max_steps: 300 },
      messages: [{ id: "r-1", role: "assistant", content: "", reasoning: "First", streaming: true }],
    });
    assert.equal(store.state.messages[0].reasoning, "First thought");
  });
});

describe("transport.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetTransportStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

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

  it("initAuthToken strips ?token and ?code via replaceState and persists only in cookieless mode", () => {
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=tok-123&code=boot-1&keep=1", cookieEnabled: false });
    installWorkbenchElements(domEnv);

    initAuthToken();
    assert.equal(getAuthToken(), "tok-123");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), "tok-123");
    assert.equal(domEnv.historyCalls[0].url, "/?keep=1");

    const hdrs = buildApiHeaders({ "Content-Type": "application/json" }, { includeAuth: true });
    assert.equal(hdrs["X-Qwen-Token"], "tok-123");

    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "?token=tok-cookie", cookieEnabled: true });
    domEnv.sessionStore.setItem(TOKEN_STORAGE_KEY, "stale");
    installWorkbenchElements(domEnv);

    initAuthToken();
    assert.equal(getAuthToken(), "tok-cookie");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
  });

  it("readJsonResponse, buildApiError, apiGet, and apiPost handle CSRF and 403 recovery", async () => {
    const requests = [];
    globalThis.fetch = async (url, init = {}) => {
      requests.push({ url, init });
      if (url === "/api/state") {
        return new Response(
          JSON.stringify({ state_seq: 1, csrf_token: "csrf-xyz", session: {}, health: {} }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/scope") {
        return new Response("<html>502 Bad Gateway</html>", { status: 502 });
      }
      return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
    };

    const st = await apiGet("/api/state");
    assert.equal(st.csrf_token, "csrf-xyz");
    assert.equal(getCsrfToken(), "csrf-xyz");

    await assert.rejects(() => apiPost("/api/scope", { content: "x" }), (err) => {
      assert.equal(err.status, 502);
      assert.equal(err.message, "HTTP 502");
      return true;
    });

    await assert.rejects(() => apiPost("/api/chat/new", {}), (err) => {
      assert.equal(err.status, 403);
      return true;
    });
    assert.equal(store.authFailed, true);
    assert.equal(requests[1].init.headers["X-Qwen-CSRF"], "csrf-xyz");

    submitReauthToken("new-tok");
    assert.equal(store.authFailed, false);
    assert.equal(getAuthToken(), "new-tok");

    const parsedEmpty = await readJsonResponse(new Response(null, { status: 204 }));
    assert.deepEqual(parsedEmpty, { data: null, text: "" });
    const builtErr = buildApiError({ status: 500 }, null, "plain failure");
    assert.equal(builtErr.message, "plain failure");
  });

  it("apiGet triggers auth failure on 403 unless skipAuthHeader, apiPost bails on authInvalidated, and live SSE disconnect shows connecting", async () => {
    const fetchCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      fetchCalls.push({ url, method: init.method || "GET" });
      return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
    };

    await assert.rejects(() => apiGet("/api/state", { skipAuthHeader: true }), { status: 403 });
    assert.equal(store.authFailed, false);

    await assert.rejects(() => apiGet("/api/llm/models"), { status: 403 });
    assert.equal(store.authFailed, true);

    resetTransportStateForTest();
    resetStateStoreForTest();
    fetchCalls.length = 0;
    await assert.rejects(() => apiPost("/api/chat/new", {}), { status: 403 });
    assert.equal(store.authFailed, true);
    assert.deepEqual(
      fetchCalls.map((c) => `${c.method} ${c.url}`),
      ["GET /api/state"]
    );

    resetTransportStateForTest();
    resetStateStoreForTest();
    let createdSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class CapturingEventSource extends OrigEventSource {
      constructor(url) {
        super(url);
        createdSource = this;
      }
    };
    connectSSE({ silent: true });
    assert.ok(createdSource);
    assert.equal(els.sseIndicator.classList.contains("sse-connecting"), false);
    for (const fn of createdSource.listeners.get("open") || []) fn();
    assert.equal(els.sseIndicator.classList.contains("sse-connected"), true);
    await createdSource.onerror();
    assert.equal(els.sseIndicator.classList.contains("sse-connecting"), true);
  });

  it("connectSSE broadcasts assessment_started and assessment_finished events over BroadcastChannel", () => {
    let createdSource = null;
    const OrigEventSource = globalThis.EventSource;
    globalThis.EventSource = class CapturingEventSource extends OrigEventSource {
      constructor(url) {
        super(url);
        createdSource = this;
      }
    };
    const peerChannel = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    const received = [];
    peerChannel.addEventListener("message", (ev) => received.push(ev.data));

    connectSSE({ silent: true });
    const startPayload = {
      run_id: "chat-sse-1",
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/items",
      status: "running",
      timestamp: "2026-12-06T12:00:00.000Z",
    };
    for (const fn of createdSource.listeners.get("assessment_started") || []) {
      fn({ data: JSON.stringify(startPayload) });
    }
    assert.equal(store.activeAssessment?.run_id, "chat-sse-1");
    assert.equal(received.length, 1);
    assert.equal(received[0].type, "sse-assessment-event");
    assert.equal(received[0].eventName, "assessment_started");
    assert.equal(received[0].payload.run_id, "chat-sse-1");
    peerChannel.close();
  });

  it("verifyCookieRejection switches cookielessMode on 401/403 and fetchState deduplicates concurrent requests", async () => {
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: true });
    installWorkbenchElements(domEnv);
    resetTransportStateForTest();
    initAuthToken();
    assert.equal(isCookielessMode(), false);

    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ error: "Auth required" }), { status: 401 });
      }
      return new Response("{}", { status: 200 });
    };
    const rejected = await verifyCookieRejection();
    assert.deepEqual(rejected, { rejected: true, reachable: true });
    setCookielessMode(true);
    assert.equal(isCookielessMode(), true);

    resetTransportStateForTest();
    setCookielessMode(false);
    let stateFetchCount = 0;
    let releaseFirst;
    const firstGate = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        stateFetchCount += 1;
        if (stateFetchCount === 1) await firstGate;
        return new Response(
          JSON.stringify({ state_seq: stateFetchCount, csrf_token: `csrf-${stateFetchCount}` }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 200 });
    };

    const p1 = fetchState({ quiet: true });
    const p2 = fetchState({ quiet: true });
    assert.equal(stateFetchCount, 1);
    releaseFirst();
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1, true);
    assert.equal(r2, true);
    assert.equal(getCsrfToken(), "csrf-1");

    const r3 = await fetchState({ quiet: true });
    assert.equal(stateFetchCount, 2);
    assert.equal(r3, true);
    assert.equal(getCsrfToken(), "csrf-2");
  });

  it("handles since_seq unchanged polling, apiPost 403 CSRF refresh retry, forceHeaderAuth SSE retry, resync dedup, and reasoning_delta SSE", async () => {
    // 1. apiPost 403 CSRF refresh retry succeeds when /api/state returns a rotated csrf_token
    let csrfStep = 0;
    const postCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        csrfStep += 1;
        return new Response(
          JSON.stringify({
            state_seq: csrfStep,
            csrf_token: csrfStep === 1 ? "csrf-old" : "csrf-fresh",
            session: { status: "stopped", phase: "idle" },
            health: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/chat/new") {
        postCalls.push(init.headers["X-Qwen-CSRF"]);
        if (init.headers["X-Qwen-CSRF"] === "csrf-old") {
          return new Response(JSON.stringify({ error: "Invalid CSRF" }), { status: 403 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };

    await apiGet("/api/state");
    assert.equal(getCsrfToken(), "csrf-old");
    const postOk = await apiPost("/api/chat/new", {});
    assert.equal(postOk.ok, true);
    assert.deepEqual(postCalls, ["csrf-old", "csrf-fresh"]);
    assert.equal(store.authFailed, false);

    // 2. startPolling sends ?since_seq=<N> and preserves store.state on { unchanged: true }
    resetTransportStateForTest();
    resetStateStoreForTest();
    applyState({
      state_seq: 42,
      session: { status: "running", phase: "idle" },
      messages: [{ id: "m-keep", role: "user", content: "preserve me" }],
    });
    const polledUrls = [];
    globalThis.fetch = async (url) => {
      polledUrls.push(url);
      return new Response(
        JSON.stringify({ unchanged: true, state_seq: 42, csrf_token: "csrf-poll" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    };
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const pendingTimers = [];
    let nextFakeId = 50000;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 100) {
        const id = ++nextFakeId;
        pendingTimers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id >= 50000) return;
      origClearTimeout(id);
    };

    try {
      startPolling({ immediate: true });
      await new Promise((r) => origSetTimeout(r, 10));
      assert.equal(polledUrls[0], "/api/state?since_seq=42");
      assert.equal(store.state.messages.length, 1);
      assert.equal(store.state.messages[0].id, "m-keep");

      // 3. SSE resync followed immediately by state does NOT trigger redundant fetchState
      resetTransportStateForTest();
      let stateGetsDuringResync = 0;
      globalThis.fetch = async (url) => {
        if (String(url).startsWith("/api/state")) stateGetsDuringResync += 1;
        return new Response(JSON.stringify({ state_seq: 50, session: {}, health: {} }), { status: 200 });
      };
      let capturedSource = null;
      const OrigES = globalThis.EventSource;
      globalThis.EventSource = class extends OrigES {
        constructor(url) {
          super(url);
          capturedSource = this;
        }
      };
      const reasoningEvents = [];
      registerTransportCallbacks({
        onReasoningDelta: (d) => reasoningEvents.push(d),
      });
      connectSSE({ silent: true });
      for (const fn of capturedSource.listeners.get("reasoning_delta") || []) {
        fn({ data: JSON.stringify({ id: "r-sse", delta: "abc", state_seq: 43 }) });
      }
      for (const fn of capturedSource.listeners.get("reasoning_delta") || []) {
        fn({ data: JSON.stringify({ id: "r-sse", delta: "dup", state_seq: 42 }) });
      }
      assert.equal(reasoningEvents.length, 1);
      assert.equal(reasoningEvents[0].delta, "abc");

      for (const fn of capturedSource.listeners.get("resync") || []) {
        fn({ data: "{}" });
      }
      for (const fn of capturedSource.listeners.get("state") || []) {
        fn({ data: JSON.stringify({ state_seq: 44, session: { status: "running", phase: "idle" }, health: {} }) });
      }
      assert.equal(stateGetsDuringResync, 0);

      // 4. scheduleSseRetry / enterFallbackMode preserves forceHeaderAuth in cookieless header stream mode
      resetTransportStateForTest();
      setMemoryAuthToken("tok-header-retry");
      const sseRequestHeaders = [];
      let streamDisconnectCount = 0;
      globalThis.fetch = async (url, init = {}) => {
        if (url === "/api/events") {
          sseRequestHeaders.push(init.headers);
          streamDisconnectCount += 1;
          return new Response("down", { status: 503 });
        }
        return new Response(JSON.stringify({ state_seq: 45, session: {}, health: {} }), { status: 200 });
      };
      pendingTimers.length = 0;
      connectSSE({ silent: true, forceHeaderAuth: true });
      await new Promise((r) => origSetTimeout(r, 15));
      const retryTimer = pendingTimers.find((t) => t.delay >= 10000);
      assert.ok(retryTimer, "Expected SSE retry timer in fallback mode");
      retryTimer.fn();
      await new Promise((r) => origSetTimeout(r, 15));
      assert.equal(streamDisconnectCount, 2);
      assert.equal(sseRequestHeaders[1]["X-Qwen-Token"], "tok-header-retry");
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });
});

describe("messages.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateCallbacksForTest();
    resetStateStoreForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetStateStoreForTest();
    resetStateCallbacksForTest();
    domEnv.restore();
    refreshEls();
  });

  it("handleAssistantDelta and flushStreamingUpdates stream incrementally and deduplicate state_seq", () => {
    store.state.session.status = "running";
    store.state.session.phase = "thinking";

    handleAssistantDelta({ id: "m-1", delta: "Hello", state_seq: 10 });
    handleAssistantDelta({ id: "m-1", delta: "stale", state_seq: 9 });
    handleAssistantDelta({ id: "m-1", delta: " world", state_seq: 11 });

    assert.equal(store.state.session.phase, "streaming");
    assert.equal(els.messagesList.getAttribute("aria-busy"), "true");
    assert.equal(els.emptyState.hidden, true);
    assert.equal(els.messagesList.hidden, false);

    flushStreamingUpdates();
    assert.equal(els.messagesList.children.length, 1);
    const bodyText = els.messagesList.children[0].querySelector(".md-body").textContent;
    assert.equal(bodyText, "Hello world");

    handleAssistantDelta({ id: "m-1", delta: "!\n\n```js\nconst x = 1;", state_seq: 12 });
    flushStreamingUpdates();
    handleAssistantDelta({ id: "m-1", delta: "\n```", state_seq: 13 });
    flushStreamingUpdates();
    assert.ok(els.messagesList.children[0].querySelector(".md-code-block"));
  });

  it("renderMessages renders user, tool, error, and assistant cards and preserves toolOpenState", () => {
    store.state.messages = [
      { id: "u1", role: "user", content: "Check host", ts: "12:00:00" },
      {
        id: "t1",
        role: "tool",
        name: "bash",
        arguments: { command: "id" },
        content: "exit=0\nuid=10001",
        approved: true,
        auto_approved: false,
      },
      { id: "e1", role: "error", content: "Upstream timeout" },
      {
        id: "a1",
        role: "assistant",
        content: "Done",
        streaming: false,
        usage: { total_tokens: 42 },
      },
    ];
    renderMessages();
    assert.equal(els.messagesList.children.length, 4);
    assert.equal(els.messagesList.children[0].querySelector(".msg-user-text").textContent, "Check host");
    assert.ok(els.messagesList.children[1].querySelector("details").open);
    assert.equal(els.messagesList.children[2].querySelector(".error-card-body").textContent, "Upstream timeout");
    assert.ok(els.messagesList.children[3].textContent.includes("42 tok"));

    // Toggle tool details closed and verify state survives re-render
    const detailsEl = els.messagesList.children[1].querySelector("details");
    detailsEl.open = false;
    detailsEl.dispatchEvent({ type: "toggle" });
    store.state.messages[3] = { ...store.state.messages[3], content: "Done!" };
    renderMessages();
    assert.equal(els.messagesList.children[1].querySelector("details").open, false);

    store.state.messages = [];
    store.state.session.status = "stopped";
    store.state.health.docker = { image: "custom/qwen:9", image_exists: false };
    renderMessages();
    assert.equal(els.messagesList.children.length, 0);
    assert.equal(store.renderedMessageCache.size, 0);
    assert.equal(store.toolOpenState.size, 0);
    assert.match(els.emptyStatusHint.textContent, /Docker-образ custom\/qwen:9 ещё не собран/);

    store.state.health.docker = { image: "", image_exists: false };
    renderMessages();
    assert.equal(els.emptyStatusHint.textContent.includes("qwen-caido:1"), false);
  });

  it("renderMessages formats assessment_run tool outputs with summary, per-check table, and findings list", () => {
    store.state.messages = [
      {
        id: "t-assess-1",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "api",
          url: "https://staging.example.org/api/items",
          checks: ["json_exposure", "jwt_none"],
        },
        content: JSON.stringify({
          requests: 3,
          results: [
            { scenario: "json_exposure", status: "finding", detail: "GET HTTP 200; JSON: да; подозрительных имён: 1" },
            { scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401; отклонено" },
          ],
          findings: [
            {
              rule: "api.sensitive-fields",
              severity: "info",
              title: "Ответ JSON содержит потенциально чувствительные поля",
              evidence: "GET /api/items: HTTP 200; имена полей: api_key",
              recommendation: "Возвращайте только нужные клиенту поля.",
            },
          ],
        }),
        approved: true,
        auto_approved: false,
      },
      {
        id: "t-assess-err",
        role: "tool",
        name: "assessment_run",
        arguments: { mode: "http", url: "https://evil.invalid/" },
        content: JSON.stringify({ error: "URL отсутствует в SCOPE.md" }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    assert.equal(els.messagesList.children.length, 2);

    const okCard = els.messagesList.children[0];
    assert.equal(okCard.querySelector(".cat-badge").textContent, "Аудит");
    const outerDetails = okCard.querySelector("details");
    assert.equal(outerDetails.open, true);
    assert.match(okCard.querySelector("summary").textContent, /запросов 3, проверок 2, находок 1/);
    const rows = okCard.querySelector("tbody").querySelectorAll("tr");
    assert.equal(rows.length, 2);
    assert.match(rows[0].textContent, /Чувствительные поля JSON/);
    assert.match(rows[0].textContent, /находка/);
    assert.match(rows[1].textContent, /JWT alg=none/);
    assert.match(rows[1].textContent, /неопределённо/);
    assert.match(okCard.textContent, /Находки \(1\)/);
    assert.match(okCard.textContent, /api\.sensitive-fields/);
    assert.match(okCard.textContent, /Возвращайте только нужные клиенту поля/);
    const nestedRawDetails = okCard.querySelectorAll("details")[1];
    assert.ok(nestedRawDetails);
    assert.equal(nestedRawDetails.open, false);

    const errCard = els.messagesList.children[1];
    assert.match(errCard.textContent, /URL отсутствует в SCOPE\.md/);
  });

  it("renderMessages renders P1 comparison, spec_summary, and request_method on assessment_run cards", () => {
    store.state.messages = [
      {
        id: "t-assess-p1",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "access",
          request_method: "PUT",
          url: "https://staging.example.org/api/orders/1",
          other_url: "https://staging.example.org/api/orders/2",
          include_unauth: true,
        },
        content: JSON.stringify({
          requests: 3,
          method: "PUT",
          results: [{ scenario: "access", status: "finding", detail: "Одинаковый HTTP 200" }],
          findings: [],
          comparison: [
            { role: "owner", status: 200, bytes: 120 },
            { role: "other", status: 200, bytes: 120 },
            { role: "unauth", status: 401, bytes: 18 },
          ],
          spec_summary: { title: "Shop API", api_version: "2.0", endpoint_count: 6 },
        }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    assert.match(card.querySelector(".tool-arg-preview").textContent, /PUT https:\/\/staging\.example\.org\/api\/orders\/1/);
    assert.match(card.textContent, /Метод: PUT/);
    assert.match(card.textContent, /Другой URL: https:\/\/staging\.example\.org\/api\/orders\/2/);
    assert.match(card.textContent, /Без авторизации: да/);
    assert.match(card.textContent, /owner: HTTP 200 \(120 Б\)/);
    assert.match(card.textContent, /Shop API v2\.0 · endpoints: 6/);
  });

  it("renderMessages renders P2 diagnostics baseline_vs_probe details, comparison table, and OWASP/CWE badges", () => {
    store.state.messages = [
      {
        id: "t-assess-p2",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "api",
          request_method: "POST",
          url: "https://staging.example.org/api/users",
          checks: ["mass_assignment"],
        },
        content: JSON.stringify({
          requests: 3,
          method: "POST",
          comparison: [
            { role: "owner", method: "GET", url: "https://staging.example.org/api/orders/1", status: 200, bytes: 95, sha256: "deadbeef12345678" },
            { role: "other", method: "GET", url: "https://staging.example.org/api/orders/1", status: 403, bytes: 24, sha256: "cafebabe87654321" },
          ],
          results: [
            {
              scenario: "mass_assignment",
              status: "finding",
              detail: "POST HTTP 200; приняты лишние поля",
              diagnostics: {
                method: "POST",
                path: "/api/users",
                status: 200,
                content_type: "application/json",
                bytes: 184,
                duration_ms: 19,
                owasp_api: "API3:2023",
                cwe: "CWE-915",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 140,
                  probe_status: 200,
                  probe_bytes: 184,
                  added_keys: ["role", "is_admin"],
                  removed_keys: [],
                  changed_keys: ["updated_at"],
                  added_count: 3,
                },
              },
            },
          ],
          findings: [
            {
              rule: "api.mass-assignment",
              severity: "medium",
              title: "Возможное массовое назначение (BOPLA)",
              evidence: "POST /api/users: добавлено поле role",
              recommendation: "Используйте явный allowlist полей.",
              owasp_api: "API3:2023",
              cwe: "CWE-915",
            },
          ],
        }),
        approved: true,
        auto_approved: false,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    // Results table still has 1 row (diagnostics uses list, not nested tr)
    const resultRows = card.querySelectorAll("tbody")[1].querySelectorAll("tr");
    assert.equal(resultRows.length, 1);
    assert.match(card.textContent, /API3:2023/);
    assert.match(card.textContent, /CWE-915/);
    assert.match(card.textContent, /POST \/api\/users/);
    assert.match(card.textContent, /184 Б/);
    assert.match(card.textContent, /19 мс/);
    assert.match(card.textContent, /role, is_admin \(всего 3\)/);
    assert.match(card.textContent, /deadbeef1234/);
    assert.match(card.textContent, /owner: HTTP 200 \(95 Б\)/);
  });

  it("renderMessages redacts secret query parameters in assessment_run url and other_url", () => {
    store.state.messages = [
      {
        id: "t-assess-secret-urls",
        role: "tool",
        name: "assessment_run",
        arguments: {
          mode: "access",
          request_method: "GET",
          url: "https://staging.example.org/api/orders/1?api_key=leak-primary&view=full",
          other_url: "https://staging.example.org/api/orders/2?token=leak-other&tab=items",
          openapi_url: "https://staging.example.org/openapi.json?secret=leak-spec&v=1",
        },
        content: JSON.stringify({
          requests: 2,
          mode: "access",
          results: [{ scenario: "access", status: "clear", detail: "HTTP 403" }],
          findings: [],
        }),
        approved: true,
      },
    ];
    renderMessages();
    const card = els.messagesList.children[0];
    assert.equal(card.textContent.includes("leak-primary"), false);
    assert.equal(card.textContent.includes("leak-other"), false);
    assert.equal(card.textContent.includes("leak-spec"), false);
    assert.match(card.querySelector(".tool-arg-preview").textContent, /api_key=%5BREDACTED%5D/);
    assert.match(card.textContent, /secret=%5BREDACTED%5D/);
    assert.match(card.textContent, /Другой URL: https:\/\/staging\.example\.org\/api\/orders\/2\?token=%5BREDACTED%5D&tab=items/);
  });

  it("renders live and finalized thinking blocks safely, folds <think> tags, and supports interrupted/Continue/Retry cards", () => {
    const callbacksFired = { continueCount: 0, retryTexts: [] };
    registerMessageCallbacks({
      onContinueTurn: () => {
        callbacksFired.continueCount += 1;
      },
      onRetryPrompt: (text) => {
        callbacksFired.retryTexts.push(text);
      },
    });

    // 1. Live reasoning_delta renders open <details class="thinking-block">, then auto-collapses when answer streams
    store.state.session.status = "running";
    store.state.session.phase = "idle";
    handleReasoningDelta({ id: "m-think", delta: "Analyzing <script>alert(1)</script>", state_seq: 1 });
    flushStreamingUpdates();

    assert.equal(els.messagesList.children.length, 1);
    const liveCard = els.messagesList.children[0];
    const thinkDetails = liveCard.querySelector("details.thinking-block");
    assert.ok(thinkDetails);
    assert.equal(thinkDetails.hidden, false);
    assert.equal(thinkDetails.open, true);
    assert.equal(thinkDetails.classList.contains("is-live"), true);
    assert.equal(liveCard.querySelectorAll("script").length, 0);
    assert.ok(thinkDetails.textContent.includes("<script>alert(1)</script>"));

    handleAssistantDelta({ id: "m-think", delta: "Safe answer", state_seq: 2 });
    flushStreamingUpdates();
    assert.equal(thinkDetails.open, false);
    assert.equal(thinkDetails.classList.contains("is-live"), false);
    assert.equal(liveCard.querySelector(".md-body").textContent, "Safe answer");

    // 2. Manual user toggle on thinking-block survives subsequent updates
    thinkDetails.open = true;
    thinkDetails.dispatchEvent({ type: "toggle" });
    handleAssistantDelta({ id: "m-think", delta: "!", state_seq: 3 });
    flushStreamingUpdates();
    assert.equal(thinkDetails.open, true);

    // 3. <think> inside content, interrupted partial card, Continue on step_limit/length, and Retry on error
    store.state.messages = [
      { id: "u-retry", role: "user", content: "Check /api/users" },
      {
        id: "a-int",
        role: "assistant",
        content: "<think>thought <img src=x onerror=alert(9)></think>\nPartial reply",
        interrupted: true,
        streaming: false,
      },
      { id: "e-retry", role: "error", content: "ReadTimeout" },
      {
        id: "a-limit",
        role: "assistant",
        content: "Stopped at limit",
        finish_reason: "length",
        truncated: true,
        step_limit: true,
        streaming: false,
      },
    ];
    store.state.session.status = "running";
    store.state.session.phase = "idle";
    store.state.session.step_limit_reached = true;
    renderMessages();

    const intRow = els.messagesList.children[1];
    assert.ok(intRow.querySelector(".msg-interrupted-badge"));
    assert.ok(intRow.querySelector("details.thinking-block"));
    assert.equal(intRow.querySelectorAll("img").length, 0);
    assert.equal(intRow.querySelector(".md-body").textContent, "Partial reply");

    const errRow = els.messagesList.children[2];
    const retryBtn = errRow.querySelector(".msg-retry-btn");
    assert.ok(retryBtn);
    assert.equal(retryBtn.disabled, false);
    retryBtn.click();
    assert.deepEqual(callbacksFired.retryTexts, ["Check /api/users"]);

    const limitRow = els.messagesList.children[3];
    const continueBtn = limitRow.querySelector(".msg-continue-btn");
    assert.ok(continueBtn);
    assert.equal(continueBtn.disabled, false);
    continueBtn.click();
    assert.equal(callbacksFired.continueCount, 1);

    // Buttons disable cleanly when session is busy
    store.state.session.phase = "thinking";
    renderMessages();
    assert.equal(els.messagesList.children[2].querySelector(".msg-retry-btn").disabled, true);
    assert.equal(els.messagesList.children[3].querySelector(".msg-continue-btn").disabled, true);
  });
});

describe("modals.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("openModal/closeModal toggle background inertness and guard dirty SCOPE.md edits", () => {
    store.initialStateLoaded = true;
    store.state.scope.content = "original scope";
    els.editScopeBtn.focus();

    openScopeModal();
    assert.equal(els.scopeModal.hidden, false);
    assert.equal(els.appShell.inert, true);
    assert.equal(domEnv.doc.activeElement, els.scopeEditorTextarea);

    els.scopeEditorTextarea.value = "edited scope";
    assert.equal(isScopeModalDirty(), true);

    domEnv.win.confirm = () => false;
    assert.equal(closeModal(els.scopeModal), false);
    assert.equal(els.scopeModal.hidden, false);

    syncScopeOriginalContent("edited scope");
    assert.equal(isScopeModalDirty(), false);
    assert.equal(closeModal(els.scopeModal), true);
    assert.equal(els.scopeModal.hidden, true);
    assert.equal(els.appShell.inert, false);
    assert.equal(domEnv.doc.activeElement, els.editScopeBtn);
  });

  it("renderLogsModal renders ARIA filter tabs and updates dynamic build status", () => {
    store.state.logs = [
      { seq: 1, ts: "12:00:00", source: "server", text: "booted" },
      { seq: 2, ts: "12:00:01", source: "docker", text: "container ready" },
    ];
    store.logSources = new Set(["all", "server", "docker"]);
    openModal(els.logsModal);
    const tabs = els.logsFilterBar.querySelectorAll('[role="tab"]');
    assert.equal(tabs.length, 3);
    assert.ok(tabs[0].id);
    assert.equal(tabs[0].getAttribute("aria-selected"), "true");
    assert.equal(tabs[0].getAttribute("aria-controls"), "logs-stream");
    assert.equal(els.logsStream.getAttribute("aria-labelledby"), tabs[0].id);

    tabs[2].click();
    assert.equal(store.activeLogFilter, "docker");
    assert.equal(els.logsStream.getAttribute("aria-labelledby"), tabs[2].id);
    assert.equal(els.logsStream.children.length, 1);

    appendLogToLogsModal({ seq: 3, ts: "12:00:02", source: "docker", text: "exec ok" });
    assert.equal(els.logsStream.children.length, 2);
    store.state.health.docker = { building: true, image: "custom/qwen:2.1" };
    renderLogsModal({ forceFull: true });
    assert.match(els.logsBuildStatus.textContent, /custom\/qwen:2\.1/);
    assert.equal(els.logsBuildStatus.textContent.includes("qwen-caido:1"), false);
    closeModal(els.logsModal);
  });

  it("renderLogsModal handles incremental tail-diffing and MAX_LOGS DOM cap", () => {
    store.logEpoch = 1;
    store.state.logs = [
      { seq: 1, ts: "12:00:00", source: "docker", text: "starting" },
      { seq: 2, ts: "12:00:01", source: "docker", text: "ready" },
    ];
    openModal(els.logsModal);
    assert.equal(els.logsStream.children.length, 2);

    // Incremental snapshot update appends only the new tail entry without full DOM clear
    const firstNode = els.logsStream.children[0];
    store.state.logs = [
      ...store.state.logs,
      { seq: 3, ts: "12:00:02", source: "docker", text: "listening" },
    ];
    renderLogsModal({ forceFull: false });
    assert.equal(els.logsStream.children.length, 3);
    assert.equal(els.logsStream.children[0], firstNode);

    // Live appendLogToLogsModal enforces MAX_LOGS DOM cap cleanly
    for (let i = 4; i <= MAX_LOGS + 5; i += 1) {
      appendLogToLogsModal({ seq: i, ts: "12:00:03", source: "docker", text: `line-${i}` });
    }
    assert.equal(els.logsStream.children.length, MAX_LOGS);
    assert.match(els.logsStream.lastElementChild.textContent, new RegExp(`line-${MAX_LOGS + 5}`));
  });
});

describe("views.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("renders header, health, flags, budget, MCP tools, approval dock, and composer", () => {
    store.initialStateLoaded = true;
    store.state.session = {
      status: "running",
      phase: "waiting_approval",
      flags: {
        provider: "aimlapi",
        model: "aimlapi/qwen4-35b-a3b-uncensored",
        base_url: "",
        network: true,
        login: false,
        security: "auto",
        bypass_permissions: false,
      },
      tools: ["bash"],
      mcp_servers: { Shell: ["bash"] },
      history_bytes: 9500,
      history_limit: 10000,
      last_error: null,
    };
    store.draftFlags = { ...store.state.session.flags };
    store.state.health = {
      llm: {
        ok: true,
        provider: "aimlapi",
        model: "aimlapi/qwen4-35b-a3b-uncensored",
        api_key_set: true,
        key_source: "session",
        api_keys_set: { aimlapi: true },
        key_sources: { aimlapi: "session" },
        detail: "OK",
      },
      docker: { ok: true, image: "qwen-client:1", image_exists: true, apparmor_loaded: true },
    };
    store.state.pending_approval = {
      id: "apr-1",
      name: "bash",
      arguments: JSON.stringify({ command: "ls -la" }),
    };

    renderHeader();
    assert.equal(els.sessionStatusText.textContent, "Активна");
    assert.equal(els.headerPhasePill.hidden, false);

    renderHealth();
    assert.equal(els.healthLlmTitle.textContent, "AI/ML API");
    assert.equal(els.healthLlmBadge.textContent, "Готов");
    assert.equal(els.healthDockerImage.textContent, "qwen-client:1");
    store.state.health.docker.image = "";
    renderHealth();
    assert.equal(els.healthDockerImage.textContent, "—");
    store.state.health.docker.image = "qwen-client:1";

    renderFlags();
    assert.equal(els.llmKeySection.hidden, false);
    assert.equal(els.llmKeyRequiredHint.hidden, true);
    assert.equal(els.llmKeyStatus.textContent, "Ключ: в памяти");

    renderSessionAndBudget();
    assert.equal(els.contextBudgetPct.textContent, "95%");
    assert.equal(els.contextBudgetBar.getAttribute("aria-valuenow"), "95");
    assert.ok(els.contextBudgetFill.classList.contains("level-danger"));

    renderMcpTools();
    assert.equal(els.toolsTotalBadge.textContent, "1");

    renderApprovalDock();
    assert.equal(els.approvalDock.hidden, false);
    assert.equal(els.approvalToolName.textContent, "bash");
    assert.equal(els.approvalNetworkWarn.hidden, false);
    assert.equal(els.approvalHighlights.hidden, false);

    els.composerInput.value = "/new";
    store.state.pending_approval = null;
    store.state.session.phase = "idle";
    renderComposer();
    assert.equal(els.composerSendBtn.disabled, false);
  });

  it("getToolCategory classifies assessment_ tools and renderMcpTools merges session.tools with non-empty mcp_servers", () => {
    assert.deepEqual(getToolCategory("assessment_run"), {
      id: "assessment",
      label: "Аудит",
      cls: "cat-mcp",
    });
    assert.deepEqual(getToolCategory("assessment_catalog"), {
      id: "assessment",
      label: "Аудит",
      cls: "cat-mcp",
    });

    store.state.session.mcp_servers = {
      Shell: ["bash"],
      Playwright: ["browser_navigate"],
    };
    store.state.session.tools = [
      "bash",
      "browser_navigate",
      "assessment_catalog",
      "assessment_run",
      "custom_extra_tool",
    ];
    renderMcpTools();
    assert.equal(els.toolsTotalBadge.textContent, "5");
    const groups = els.mcpToolsContainer.querySelectorAll(".tool-group");
    assert.equal(groups.length, 4);
    const groupTexts = groups.map((g) => g.textContent);
    assert.ok(groupTexts.some((t) => t.includes("Аудит") && t.includes("assessment_catalog") && t.includes("assessment_run")));
    assert.ok(groupTexts.some((t) => t.includes("Прочие") && t.includes("custom_extra_tool")));
    assert.ok(groupTexts.some((t) => t.includes("Shell") && t.includes("bash")));
    assert.ok(groupTexts.some((t) => t.includes("Playwright") && t.includes("browser_navigate")));
  });

  it("renderApprovalDock highlights assessment_run fields and clearly flags state-changing checks", () => {
    store.state.pending_approval = {
      id: "apr-assess-mut",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        url: "https://staging.example.org/api/items",
        checks: ["nosql_operator", "mass_assignment"],
        request_method: "POST",
        parameter: "filter.name",
        field: "filter.name",
        readback_url: "https://staging.example.org/api/items/test-1",
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalDock.hidden, false);
    assert.equal(els.approvalCategoryBadge.textContent, "Аудит");
    assert.equal(els.approvalHighlights.hidden, false);
    const hlText = els.approvalHighlights.textContent;
    assert.match(hlText, /State-Changing/);
    assert.match(hlText, /POST/);
    assert.match(hlText, /nosql_operator/);
    assert.match(hlText, /mass_assignment/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/items/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/items\/test-1/);
    assert.match(hlText, /filter\.name/);
    assert.match(hlText, /api/);

    store.state.pending_approval = {
      id: "apr-assess-access",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "function",
        url: "https://staging.example.org/api/admin",
        scenarios: ["headers"],
      }),
    };
    renderApprovalDock();
    const accessHlText = els.approvalHighlights.textContent;
    assert.equal(accessHlText.includes("State-Changing"), false);
    assert.match(accessHlText, /access/);
    assert.match(accessHlText, /function/);
    assert.match(accessHlText, /headers/);
  });

  it("renderApprovalDock renders P1 public_assessment_args fields and flags PUT/PATCH/DELETE as State-Changing", () => {
    store.state.pending_approval = {
      id: "apr-assess-p1",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        request_method: "PATCH",
        content_type: "application/json",
        url: "https://staging.example.org/api/orders/1?view=full&token=***",
        other_url: "https://staging.example.org/api/orders/2",
        checks: ["mass_assignment", "rate_limit"],
        body_keys: ["status", "role"],
        json_body_keys: ["status", "role"],
        raw_request_summary: "PATCH /api/orders/1",
        setup_summary: "POST /api/login",
        has_authorization: true,
        has_cookie: true,
        has_owner_creds: true,
        has_other_creds: true,
        has_custom_headers: true,
        include_unauth: true,
      }),
    };
    renderApprovalDock();
    const hlText = els.approvalHighlights.textContent;
    assert.match(hlText, /State-Changing/);
    assert.match(hlText, /Изменяющий метод/);
    assert.match(hlText, /PATCH/);
    assert.match(hlText, /application\/json/);
    assert.match(hlText, /https:\/\/staging\.example\.org\/api\/orders\/2/);
    assert.match(hlText, /status, role/);
    assert.match(hlText, /PATCH \/api\/orders\/1/);
    assert.match(hlText, /POST \/api\/login/);
    assert.match(hlText, /Authorization/);
    assert.match(hlText, /Cookie/);
    assert.match(hlText, /Custom Headers/);
    assert.match(hlText, /Owner creds/);
    assert.match(hlText, /Other creds/);
    assert.match(hlText, /Да \(без токена\)/);

    // graphql_schema defaults to POST unless explicit GET
    store.state.pending_approval = {
      id: "apr-gql-post",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);
    assert.match(els.approvalHighlights.textContent, /graphql_schema/);

    store.state.pending_approval = {
      id: "apr-gql-get",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        request_method: "GET",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    store.state.pending_approval = {
      id: "apr-gql-raw-get",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        raw_request_summary: "GET /graphql",
        url: "https://staging.example.org/graphql",
        checks: ["graphql_schema"],
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    // Owner/other prefixed mutating raw_request_summary must trigger State-Changing
    store.state.pending_approval = {
      id: "apr-access-owner-post",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: POST /api/orders/1",
        url: "https://staging.example.org/api/orders/1",
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);

    store.state.pending_approval = {
      id: "apr-access-other-delete",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: GET /api/orders/1; other: DELETE /api/orders/2",
        url: "https://staging.example.org/api/orders/1",
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);

    // Benign GET paths containing /post/ must not trigger State-Changing
    store.state.pending_approval = {
      id: "apr-access-get-post-path",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "access",
        access_kind: "object",
        raw_request_summary: "owner: GET /api/post/1; other: GET /api/post/2",
        url: "https://staging.example.org/api/post/1",
      }),
    };
    renderApprovalDock();
    assert.equal(els.approvalHighlights.textContent.includes("State-Changing"), false);

    // ssrf_probe with json/form body location triggers State-Changing even without explicit POST
    store.state.pending_approval = {
      id: "apr-ssrf-json",
      name: "assessment_run",
      arguments: JSON.stringify({
        mode: "api",
        parameter_location: "json",
        json_body_keys: ["webhook"],
        url: "https://staging.example.org/api/fetch",
        checks: ["ssrf_probe"],
      }),
    };
    renderApprovalDock();
    assert.match(els.approvalHighlights.textContent, /State-Changing/);
  });

  it("renders mandatory API key status, hints, and composer lock for both aimlapi and openai", () => {
    for (const [provider, title, envVar] of [
      ["aimlapi", "AI/ML API", "AIMLAPI_API_KEY"],
      ["openai", "OpenAI / Compatible API", "OPENAI_API_KEY"],
    ]) {
      store.state.session = {
        status: "running",
        phase: "idle",
        flags: {
          provider,
          model: "",
          base_url: "",
          network: false,
          login: false,
          security: "auto",
          bypass_permissions: false,
        },
        tools: [],
        mcp_servers: {},
        history_bytes: 0,
        history_limit: 768000,
        last_error: null,
      };
      store.draftFlags = { ...store.state.session.flags };
      store.state.health = {
        llm: {
          ok: false,
          provider,
          url: "",
          model: "",
          api_key_set: false,
          key_source: "none",
          api_keys_set: { aimlapi: false, openai: false },
          key_sources: { aimlapi: "none", openai: "none" },
          detail: "",
        },
        docker: { ok: true, image: "qwen:1", image_exists: true, apparmor_loaded: true },
      };

      renderHealth();
      assert.equal(els.healthLlmTitle.textContent, title);
      assert.equal(els.healthLlm.dataset.state, "warn");
      assert.equal(els.healthLlmBadge.textContent, "Ключ не задан");
      assert.equal(els.healthLlmPills.hidden, true);
      assert.ok(els.healthLlmDetail.textContent.includes(envVar));

      renderFlags();
      assert.equal(els.llmBaseUrlGroup.hidden, false);
      assert.equal(els.llmKeySection.hidden, false);
      assert.equal(els.llmKeyRequiredHint.hidden, true);
      assert.equal(els.llmKeyStatus.textContent, "Ключ: не задан");
      assert.ok(els.llmKeyStatus.classList.contains("badge-amber"));

      els.composerInput.value = "Привет";
      renderComposer();
      assert.equal(els.composerKeyWarning.hidden, false);
      assert.ok(els.composerKeyWarningText.textContent.includes(envVar));
      assert.equal(els.composerSendBtn.disabled, true);

      els.composerInput.value = "/new";
      renderComposer();
      assert.equal(els.composerSendBtn.disabled, false);

      store.state.health.llm = {
        ...store.state.health.llm,
        ok: true,
        api_key_set: true,
        key_source: "session",
        api_keys_set: { aimlapi: provider === "aimlapi", openai: provider === "openai" },
        key_sources: { aimlapi: provider === "aimlapi" ? "session" : "none", openai: provider === "openai" ? "session" : "none" },
        detail: "Доступен",
      };
      els.composerInput.value = "Привет";
      renderHealth();
      renderFlags();
      renderComposer();
      assert.equal(els.healthLlmBadge.textContent, "Готов");
      assert.equal(els.llmKeyRequiredHint.hidden, true);
      assert.equal(els.composerKeyWarning.hidden, true);
      assert.equal(els.composerSendBtn.disabled, false);
    }
  });

  it("renderPhaseBanner surfaces active chat assessment mode during running_tool phase", () => {
    store.state.session = { status: "running", phase: "running_tool" };
    store.activeAssessment = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/orders",
    };
    renderPhaseBanner();
    assert.equal(els.phaseBanner.hidden, false);
    assert.match(els.phaseBannerSub.textContent, /проверка \(api\)/i);
  });

  it("renderSessionAndBudget falls back to 768000 bytes when session.history_limit is missing or zero", () => {
    store.state.session = {
      status: "running",
      phase: "idle",
      flags: { ...DEFAULT_STATE.session.flags },
      tools: [],
      mcp_servers: {},
      history_bytes: 384000,
      history_limit: 0,
      last_error: null,
    };

    renderSessionAndBudget();
    assert.equal(els.contextBudgetPct.textContent, "50%");
    assert.equal(els.contextBudgetBar.getAttribute("aria-valuenow"), "50");
    assert.equal(
      els.contextBudgetText.textContent,
      `${formatBytes(384000)} / ${formatBytes(768000)} байт`
    );
    assert.ok(els.contextBudgetFill.classList.contains("level-ok"));
  });

  it("renders Wave 3 advanced flag inputs, step progress (Шаг X / Y), and desktop/mobile empty error banner", () => {
    store.state.session = {
      status: "running",
      phase: "thinking",
      step: 4,
      max_steps: 300,
      step_limit_reached: false,
      flags: {
        ...DEFAULT_STATE.session.flags,
        max_steps: 300,
        read_timeout: 1800,
        max_tokens: 16384,
        history_limit: 500000,
        token_limit: null,
        temperature: 0,
        host_network: true,
        local_llm_uds: true,
      },
      tools: [],
      mcp_servers: {},
      history_bytes: 100000,
      history_limit: 0,
      last_error: "LLM connection dropped",
    };
    store.draftFlags = { ...store.state.session.flags };

    syncFlagsInputs();
    assert.equal(els.flagMaxSteps.value, "300");
    assert.equal(els.flagReadTimeout.value, "1800");
    assert.equal(els.flagMaxTokens.value, "16384");
    assert.equal(els.flagHistoryLimit.value, "500000");
    assert.equal(els.flagTokenLimit.value, "");
    assert.equal(els.flagTemperature.value, "0");
    assert.equal(els.flagHostNetwork.checked, true);
    assert.equal(els.flagLocalLlmUds.checked, true);

    renderPhaseBanner();
    assert.equal(els.phaseBannerStep.hidden, false);
    assert.equal(els.phaseBannerStep.textContent, "Шаг 4 / 300");

    renderSessionAndBudget();
    assert.equal(els.sessionStepProgress.hidden, false);
    assert.equal(els.sessionStepProgress.textContent, "Шаг 4 / 300");
    assert.equal(els.contextBudgetPct.textContent, "20%");
    assert.equal(els.emptyErrorBanner.hidden, false);
    assert.equal(els.emptyErrorText.textContent, "LLM connection dropped");

    store.mobileErrorDismissedKey = "LLM connection dropped";
    renderEmptyErrorBanner();
    assert.equal(els.emptyErrorBanner.hidden, true);
  });
});

describe("actions.js", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
  });

  afterEach(() => {
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("collectFlagsPayload preserves aimlapi/openai base_url and switchDraftProvider preserves per-provider drafts", () => {
    const payload = collectFlagsPayload({
      provider: "aimlapi",
      model: " aimlapi/qwen4-35b-a3b-uncensored ",
      base_url: " https://api.aimlapi.com/v1 ",
      caido: true,
      proxy: true,
      security: "invalid-mode",
    });
    assert.equal(payload.provider, "aimlapi");
    assert.equal(payload.model, "aimlapi/qwen4-35b-a3b-uncensored");
    assert.equal(payload.base_url, "https://api.aimlapi.com/v1");
    assert.equal(payload.security, "auto");
    assert.equal(Object.hasOwn(payload, "caido"), false);
    assert.equal(Object.hasOwn(payload, "proxy"), false);

    store.draftFlags = { provider: "openai", model: "gpt-4o", base_url: "https://custom.local/v1" };
    switchDraftProvider("aimlapi");
    assert.equal(store.draftFlags.provider, "aimlapi");
    assert.equal(store.draftFlags.model, "");
    assert.equal(store.draftFlags.base_url, "");
    switchDraftProvider("openai");
    assert.equal(store.draftFlags.model, "gpt-4o");
    assert.equal(store.draftFlags.base_url, "https://custom.local/v1");
  });

  it("handleGlobalKeydown respects debounce, interactive targets, modals, and Russian Y/N shortcuts", async () => {
    const approvedCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-1" }), { status: 200 });
      }
      approvedCalls.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.pending_approval = { id: "apr-1", name: "bash", arguments: "{}" };
    store.approvalAppearedAt = Date.now();
    // Inside 350ms debounce window -> ignored
    handleGlobalKeydown({
      key: "y",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    assert.equal(approvedCalls.length, 0);

    // After debounce, interactive target (composerInput) -> ignored for Y/N
    store.approvalAppearedAt = Date.now() - 1000;
    handleGlobalKeydown({
      key: "y",
      target: els.composerInput,
      preventDefault() {},
    });
    assert.equal(approvedCalls.length, 0);

    // Non-interactive target with Russian layout 'н' -> approves
    handleGlobalKeydown({
      key: "н",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(approvedCalls.length, 1);
    assert.deepEqual(approvedCalls[0].body, { id: "apr-1", allow: true });
  });

  it("handleSessionStart, handleRefreshModels, and handleComposerSubmit guard base_url and session state", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      calls.push({ url, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-2" }), { status: 200 });
      }
      if (url === "/api/llm/models") {
        return new Response(JSON.stringify({ ok: true, models: ["gpt-4o-mini"] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    // Initialize session flags first so syncDraftFlagsFromState doesn't overwrite user draft changes
    applyState({ state_seq: 1, session: { status: "stopped", flags: { provider: "aimlapi" } } });

    // Unconfirmed custom URL skipped on quiet refresh
    store.draftFlags = {
      provider: "openai",
      model: "gpt-4o-mini",
      base_url: "https://custom.example/v1",
      security: "auto",
    };
    await handleRefreshModels({ quiet: true });
    assert.equal(calls.length, 0);

    // Explicit refresh sends confirm_base_url: true and caches confirmation
    await handleRefreshModels({ quiet: false });
    assert.ok(calls.some((c) => c.url === "/api/llm/models" && c.body?.confirm_base_url === true));
    assert.ok(store.confirmedBaseUrls.has("openai|https://custom.example/v1"));

    // Session start with unconfirmed URL cancels when window.confirm returns false
    store.confirmedBaseUrls.clear();
    domEnv.win.confirm = () => false;
    await handleSessionStart();
    assert.equal(calls.some((c) => c.url === "/api/session/start"), false);

    // Confirmed session start posts confirm_base_url: true
    domEnv.win.confirm = () => true;
    await handleSessionStart();
    assert.ok(calls.some((c) => c.url === "/api/session/start" && c.body?.confirm_base_url === true));

    // Composer /new invokes /api/chat/new even when stopped if messages exist
    store.state.session.status = "stopped";
    store.state.messages = [{ id: "u1", role: "user", content: "hi" }];
    els.composerInput.value = "/new";
    await handleComposerSubmit();
    assert.ok(calls.some((c) => c.url === "/api/chat/new"));
    assert.equal(els.composerInput.value, "");
  });

  it("handleGlobalKeydown blurs editable targets on first Escape without rejecting, then rejects on second Escape", async () => {
    const submitted = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-esc" }), { status: 200 });
      }
      submitted.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.pending_approval = { id: "apr-esc", name: "bash", arguments: "{}" };
    store.approvalAppearedAt = Date.now() - 1000;
    els.flagModel.focus();
    assert.equal(domEnv.doc.activeElement, els.flagModel);

    handleGlobalKeydown({
      key: "Escape",
      target: els.flagModel,
      preventDefault() {},
    });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(domEnv.doc.activeElement, domEnv.doc.body);
    assert.equal(submitted.length, 0);

    handleGlobalKeydown({
      key: "Escape",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(submitted.length, 1);
    assert.deepEqual(submitted[0].body, { id: "apr-esc", allow: false });
  });

  it("handleBuildImage formats toast dynamically from health.docker.image", async () => {
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-bld" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    els.toastPolite = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };
    try {
      store.state.health.docker = { building: false, image: "custom/qwen:3.0" };
      await handleBuildImage();
      assert.match(els.toastPolite.textContent, /custom\/qwen:3\.0/);
      assert.equal(els.toastPolite.textContent.includes("qwen-caido:1"), false);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("handleComposerSubmit blocks chat when API key is missing and handleLlmKeySave/Clear update key state", async () => {
    const calls = [];
    let currentKeySet = false;
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-key" }), { status: 200 });
      }
      if (url === "/api/llm/key") {
        currentKeySet = Boolean(body?.api_key);
        return new Response(
          JSON.stringify({
            ok: true,
            state: {
              state_seq: currentKeySet ? 2 : 3,
              session: {
                status: "running",
                phase: "idle",
                flags: { provider: "openai", model: "gpt-4o-mini", base_url: "" },
              },
              health: {
                llm: {
                  ok: currentKeySet,
                  provider: "openai",
                  api_key_set: currentKeySet,
                  key_source: currentKeySet ? "session" : "none",
                  api_keys_set: { aimlapi: false, openai: currentKeySet },
                  key_sources: { aimlapi: "none", openai: currentKeySet ? "session" : "none" },
                },
                docker: { ok: true, image_exists: true },
              },
            },
          }),
          { status: 200 }
        );
      }
      if (url.startsWith("/api/llm/models")) {
        return new Response(JSON.stringify({ ok: true, models: ["gpt-4o-mini"] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    els.toastPolite = domEnv.doc.createElement("div");
    els.toastAssertive = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };

    try {
      applyState({
        state_seq: 1,
        session: {
          status: "running",
          phase: "idle",
          flags: { provider: "openai", model: "gpt-4o-mini", base_url: "" },
        },
        health: {
          llm: {
            ok: false,
            provider: "openai",
            api_key_set: false,
            key_source: "none",
            api_keys_set: { aimlapi: false, openai: false },
            key_sources: { aimlapi: "none", openai: "none" },
          },
        },
      });

      els.composerInput.value = "Проверь эндпоинты";
      await handleComposerSubmit();
      assert.equal(calls.some((c) => c.url === "/api/chat/prompt"), false);
      assert.equal(els.composerInput.value, "Проверь эндпоинты");
      assert.match(els.toastPolite.textContent, /OPENAI_API_KEY/);

      els.llmApiKeyInput.value = "sk-test-secret";
      await handleLlmKeySave();
      assert.equal(els.llmApiKeyInput.value, "");
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/llm/key" &&
            c.body?.provider === "openai" &&
            c.body?.api_key === "sk-test-secret"
        )
      );
      assert.equal(hasActiveLlmApiKey(), true);
      assert.equal(els.composerKeyWarning.hidden, true);
      assert.equal(els.llmKeyRequiredHint.hidden, true);

      await handleComposerSubmit();
      assert.ok(
        calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "Проверь эндпоинты")
      );
      assert.equal(els.composerInput.value, "");

      await handleLlmKeyClear();
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/llm/key" &&
            c.body?.provider === "openai" &&
            c.body?.api_key === ""
        )
      );
      assert.equal(hasActiveLlmApiKey(), false);
      assert.equal(els.composerKeyWarning.hidden, false);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("ignores Enter during approval, accepts Y/N inside approvalJsonDetails, enforces pre-load scope guards, no_cache build, cancel turn, and auth banner", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-ctrl" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    els.toastPolite = domEnv.doc.createElement("div");
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) return 0;
      return origSetTimeout(fn, delay, ...args);
    };

    try {
      // Pre-initialStateLoaded guards keep scope editor disabled and prevent modal open
      store.initialStateLoaded = false;
      renderScopeCard();
      renderMessages();
      assert.equal(els.editScopeBtn.disabled, true);
      assert.equal(els.emptyScopeBtn.disabled, true);
      openScopeModal();
      assert.equal(els.scopeModal.hidden, true);

      store.initialStateLoaded = true;
      renderAll();
      assert.equal(els.editScopeBtn.disabled, false);
      assert.equal(els.emptyScopeBtn.disabled, false);

      // Auth banner reflects store.authFailed
      store.authFailed = true;
      renderAuthBanner();
      assert.equal(els.authErrorBanner.hidden, false);
      store.authFailed = false;
      renderAuthBanner();
      assert.equal(els.authErrorBanner.hidden, true);

      // Enter must NOT approve, while 'y'/'н' inside approvalJsonDetails MUST approve
      store.state.pending_approval = { id: "apr-details", name: "bash", arguments: '{"cmd":"id"}' };
      store.approvalAppearedAt = Date.now() - 1000;
      handleGlobalKeydown({ key: "Enter", target: domEnv.doc.body, preventDefault() {} });
      await new Promise((r) => origSetTimeout(r, 5));
      assert.equal(calls.some((c) => c.url === "/api/chat/approve"), false);

      handleGlobalKeydown({ key: "y", target: els.approvalJsonDetails, preventDefault() {} });
      await new Promise((r) => origSetTimeout(r, 10));
      assert.ok(
        calls.some(
          (c) =>
            c.url === "/api/chat/approve" &&
            c.body?.id === "apr-details" &&
            c.body?.allow === true
        )
      );

      // handleBuildImage respects #build-no-cache checkbox
      store.state.health.docker = { building: false, image: "custom/qwen:4.0" };
      els.buildNoCache.checked = true;
      await handleBuildImage();
      assert.ok(calls.some((c) => c.url === "/api/build" && c.body?.no_cache === true));

      // handleCancelTurn posts /api/chat/cancel during active phase
      store.state.session.status = "running";
      store.state.session.phase = "running_tool";
      await handleCancelTurn();
      assert.ok(calls.some((c) => c.url === "/api/chat/cancel"));
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("collectFlagsPayload converts empty numeric inputs to null, preserves 0, and wires Continue/Retry prompt actions", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, method: init.method || "GET", body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-act" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const emptyPayload = collectFlagsPayload({
      provider: "openai",
      max_steps: "",
      read_timeout: " ",
      max_tokens: null,
      history_limit: undefined,
      token_limit: "",
      temperature: "0",
      host_network: true,
      local_llm_uds: true,
    });
    assert.equal(emptyPayload.max_steps, null);
    assert.equal(emptyPayload.read_timeout, null);
    assert.equal(emptyPayload.max_tokens, null);
    assert.equal(emptyPayload.history_limit, null);
    assert.equal(emptyPayload.token_limit, null);
    assert.equal(emptyPayload.temperature, 0);
    assert.equal(emptyPayload.host_network, true);
    assert.equal(emptyPayload.local_llm_uds, true);

    bindEvents();
    els.flagMaxSteps.value = "450";
    els.flagMaxSteps.dispatchEvent({ type: "input" });
    assert.equal(store.draftFlags.max_steps, 450);
    els.flagMaxSteps.value = "";
    els.flagMaxSteps.dispatchEvent({ type: "change" });
    assert.equal(store.draftFlags.max_steps, null);

    els.flagHostNetwork.checked = true;
    els.flagHostNetwork.dispatchEvent({ type: "change" });
    els.flagLocalLlmUds.checked = true;
    els.flagLocalLlmUds.dispatchEvent({ type: "change" });
    assert.equal(store.draftFlags.host_network, true);
    assert.equal(store.draftFlags.local_llm_uds, true);

    store.state.session.status = "running";
    store.state.session.phase = "idle";
    store.state.health.llm = {
      ok: true,
      provider: "aimlapi",
      api_key_set: true,
      key_source: "session",
      api_keys_set: { aimlapi: true, openai: false },
      key_sources: { aimlapi: "session", openai: "none" },
    };

    await handleContinueTurn();
    assert.ok(calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "продолжай"));

    await handleRetryPrompt("Повтори проверку");
    assert.ok(calls.some((c) => c.url === "/api/chat/prompt" && c.body?.text === "Повтори проверку"));
  });

  it("hardens Bypass toggle with two-step confirmation, Escape disarm, and main-pane banner, plus approval keyboard ergonomics and pre-flight readiness", async () => {
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ url, body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-harden" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    // 1. Pre-flight readiness & stopped prompt chips (F3)
    store.initialStateLoaded = true;
    store.state.session.status = "stopped";
    store.state.scope.content = "# Scope\nЦель: https://example.test/app";
    store.state.health = {
      llm: { ok: false, provider: "aimlapi", api_key_set: false, key_source: "none", detail: "" },
      docker: { ok: false, image_exists: false, image: "qwen:1", detail: "Docker daemon unavailable" },
    };
    renderAll();
    assert.equal(els.emptyPrompts.hidden, false);
    assert.match(els.emptyPromptsLabel.textContent, /Подготовить первый запрос/);
    assert.ok(els.readinessKey.classList.contains("is-warn"));
    assert.ok(els.readinessDocker.classList.contains("is-err"));
    assert.match(els.readinessScopeText.textContent, /https:\/\/example\.test\/app/);
    assert.ok(els.healthDockerDetail.classList.contains("is-err"));
    assert.equal(els.healthLlmFocusBtn.hidden, false);

    // 2. Two-step Bypass arming + Escape disarm + persistent main-pane banner (F2)
    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, true);
    assert.equal(els.composerBypassText.textContent, "Подтвердить Bypass?");
    assert.ok(els.composerBypassBtn.classList.contains("is-confirming"));
    assert.equal(calls.some((c) => c.url === "/api/session/bypass"), false);

    handleGlobalKeydown({ key: "Escape", target: domEnv.doc.body, preventDefault() {} });
    assert.equal(store.bypassConfirmPending, false);
    assert.equal(els.composerBypassText.textContent, "Bypass: ВЫКЛ");

    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, true);
    await handleComposerBypassClick();
    assert.equal(store.bypassConfirmPending, false);
    assert.ok(calls.some((c) => c.url === "/api/session/bypass" && c.body?.enabled === true));
    assert.equal(els.composerBypassBanner.hidden, false);

    // Disabling Bypass happens immediately in one click
    await handleComposerBypassClick();
    assert.ok(calls.some((c) => c.url === "/api/session/bypass" && c.body?.enabled === false));
    assert.equal(els.composerBypassBanner.hidden, true);

    // 3. Approval Esc inside open #approval-json-details closes details first; Y works on sidebar button focus (F5)
    store.state.pending_approval = { id: "apr-harden", name: "bash", arguments: '{"command":"ls"}' };
    store.approvalAppearedAt = Date.now() - 1000;
    els.approvalJsonDetails.open = true;
    const jsonChild = domEnv.doc.createElement("pre");
    els.approvalJsonDetails.appendChild(jsonChild);
    handleGlobalKeydown({ key: "Escape", target: jsonChild, preventDefault() {} });
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(els.approvalJsonDetails.open, false);
    assert.equal(calls.some((c) => c.url === "/api/chat/approve"), false);

    handleGlobalKeydown({ key: "y", target: els.sessionStartBtn, preventDefault() {} });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(
      calls.some(
        (c) => c.url === "/api/chat/approve" && c.body?.id === "apr-harden" && c.body?.allow === true
      )
    );
  });

  it("polish covers Russian pluralization, logs modal focus & empty state, mobile drawer ARIA, and assistant reply copy", async () => {
    assert.equal(formatRuPlural(1, "строка", "строки", "строк"), "строка");
    assert.equal(formatRuPlural(2, "строка", "строки", "строк"), "строки");
    assert.equal(formatRuPlural(5, "строка", "строки", "строк"), "строк");
    assert.equal(formatRuPlural(11, "строка", "строки", "строк"), "строк");
    assert.equal(formatRuPlural(21, "строка", "строки", "строк"), "строка");

    // 1. Logs modal empty state & active filter tab initial focus (F12)
    store.state.logs = [];
    store.logSources = new Set(["all"]);
    openModal(els.logsModal);
    assert.match(els.logsStream.textContent, /события контейнеров, сборки образа и сервера/);
    const activeTab = els.logsFilterBar.querySelector('[aria-selected="true"]');
    assert.ok(activeTab);
    assert.equal(domEnv.doc.activeElement, activeTab);
    closeModal(els.logsModal);

    // 2. Mobile drawer sets role="dialog" and aria-modal="true" only when open (F6)
    const origMatchMedia = domEnv.win.matchMedia;
    domEnv.win.matchMedia = () => ({ matches: true, addEventListener() {} });
    try {
      initSidebarResponsiveness();
      openMobileSidebar();
      assert.equal(els.sidebar.getAttribute("role"), "dialog");
      assert.equal(els.sidebar.getAttribute("aria-modal"), "true");
      closeMobileSidebar({ restoreFocus: false });
      assert.equal(els.sidebar.getAttribute("role"), null);
      assert.equal(els.sidebar.getAttribute("aria-modal"), null);
    } finally {
      domEnv.win.matchMedia = origMatchMedia;
      initSidebarResponsiveness();
    }

    // 3. Assistant reply copy button hidden while streaming, visible when complete, + plural tool lines (F13, F14)
    const copiedTexts = [];
    const origClipboard = globalThis.navigator.clipboard;
    globalThis.navigator.clipboard = {
      async writeText(text) {
        copiedTexts.push(text);
      },
    };
    try {
      store.state.messages = [
        { id: "m-stream", role: "assistant", content: "Partial text", streaming: true },
        { id: "m-done", role: "assistant", content: "Final answer", truncated: true, streaming: false },
        { id: "m-tool", role: "tool", name: "bash", content: "line1\nline2", approved: true },
      ];
      renderMessages();
      const cards = els.messagesList.children;
      const streamCopy = cards[0].querySelector(".msg-copy-btn");
      const doneCopy = cards[1].querySelector(".msg-copy-btn");
      assert.equal(streamCopy.hidden, true);
      assert.equal(doneCopy.hidden, false);
      assert.match(cards[1].textContent, /сокращено/);
      assert.match(cards[2].textContent, /2 строки/);
      doneCopy.click();
      await new Promise((r) => setTimeout(r, 5));
      assert.deepEqual(copiedTexts, ["Final answer"]);
    } finally {
      globalThis.navigator.clipboard = origClipboard;
    }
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

  it("attaches accurate CWE and OWASP API tags to local HTTP, Docker, deps, and source findings", () => {
    const httpFindings = runAssessmentChecks(
      "http",
      "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n<html></html>"
    );
    const byHttpRule = Object.fromEntries(httpFindings.map((f) => [f.rule, f]));
    assert.equal(byHttpRule["http.csp"].owasp_api, "API8:2023");
    assert.equal(byHttpRule["http.csp"].cwe, "CWE-693");
    assert.equal(byHttpRule["http.frame-protection"].cwe, "CWE-1021");
    assert.equal(byHttpRule["http.cookie-secure"].cwe, "CWE-614");
    assert.equal(byHttpRule["http.cookie-httponly"].cwe, "CWE-1004");

    const dockerFindings = runAssessmentChecks(
      "docker",
      JSON.stringify([
        {
          Config: { User: "root" },
          HostConfig: { Privileged: true, SecurityOpt: ["apparmor=unconfined"] },
          Mounts: [{ Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock" }],
        },
      ])
    );
    const byDockerRule = Object.fromEntries(dockerFindings.map((f) => [f.rule, f]));
    assert.equal(byDockerRule["docker.privileged"].cwe, "CWE-250");
    assert.equal(byDockerRule["docker.unconfined"].cwe, "CWE-693");
    assert.equal(byDockerRule["docker.daemon-socket"].cwe, "CWE-732");

    const depsFindings = runAssessmentChecks(
      "dependencies",
      JSON.stringify({ dependencies: { pkg: "*" }, scripts: { postinstall: "sh x" } })
    );
    const byDepRule = Object.fromEntries(depsFindings.map((f) => [f.rule, f]));
    assert.equal(byDepRule["deps.floating-version"].cwe, "CWE-1104");
    assert.equal(byDepRule["deps.install-lifecycle"].cwe, "CWE-829");

    const pyFindings = runAssessmentChecks(
      "source",
      "requests.get(u, verify=False)\napp.run(host='0.0.0.0', debug=True)"
    );
    const byPyRule = Object.fromEntries(pyFindings.map((f) => [f.rule, f]));
    assert.equal(byPyRule["source.python.tls-verification"].cwe, "CWE-295");
    assert.equal(byPyRule["source.python.debug"].cwe, "CWE-489");
    assert.equal(byPyRule["source.python.bind-all-interfaces"].cwe, "CWE-1327");
  });
});

describe("assessment.js", () => {
  let domEnv;

  beforeEach(() => {
    resetTransportStateForTest();
    domEnv = installMockDom({ search: "?token=cookieless-tok", cookieEnabled: false });
    installAssessmentDom(domEnv);
  });

  afterEach(() => {
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
  });

  it("validates reports, SARIF imports, active payloads, and retest rule mappings", () => {
    const valid = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "staging.example.org", scope: "" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "Missing CSP",
          evidence: "GET /",
          recommendation: "Add CSP",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
          outcomes: [{ scenario: "headers", status: "finding", detail: "Находок: 1" }],
        },
      ],
    });
    assert.equal(valid.findings.length, 1);
    assert.throws(() => checkedReport({ version: 2 }), /версии 1/);

    const imported = sarifFindings({
      version: "2.1.0",
      runs: [
        {
          results: [
            { kind: "pass", message: { text: "ignored" } },
            {
              ruleId: "xss",
              level: "error",
              message: { text: "Reflected XSS\ndetails" },
              locations: [{ physicalLocation: { region: { startLine: 14 } } }],
            },
          ],
        },
      ],
    });
    assert.equal(imported.length, 1);
    assert.equal(imported[0].severity, "high");
    assert.ok(imported[0].evidence.startsWith("Строка 14."));

    const payload = buildActivePayload({
      url: "https://staging.example.org/search",
      methodValue: "POST:json",
      parameter: " filter.q ",
      body: '{"filter":{"q":"1"}}',
      scenarios: ["reflection"],
      delayMs: "300",
    });
    assert.equal(payload.request_method, "POST");
    assert.equal(payload.parameter_location, "json");
    assert.equal(payload.parameter, "filter.q");
    assert.equal(payload.delay_ms, 300);

    assert.equal(getRetestScenario("active.csp"), "headers");
    assert.equal(getRetestScenario("api.jwt-none"), "jwt_none");
    assert.equal(getRetestScenario("active.access-comparison"), "access");
    assert.equal(getRetestScenario("active.function-access"), "access");
    assert.equal(getRetestScenario("api.rate-limit-missing"), "rate_limit");
    assert.equal(getRetestScenario("api.ssrf-surface"), "ssrf_probe");
    assert.equal(getRetestScenario("api.openapi-drift"), "openapi_inventory");
    assert.equal(getRetestScenario("api.undocumented-fields"), "openapi_inventory");
    assert.equal(getRetestScenario("api.graphql-suggestions"), "graphql_schema");
    assert.equal(getRetestScenario("api.graphql-batching"), "graphql_schema");
    assert.equal(getRetestScenario("api.debug-error"), "json_exposure");

    assert.equal(parseQueueDelayMs(""), 0);
    assert.equal(parseQueueDelayMs("0"), 0);
    assert.equal(parseQueueDelayMs("250"), 250);
    assert.equal(parseQueueDelayMs("2000"), 2000);
    for (const bad of ["-1", "2001", "12.5", "abc"]) {
      assert.throws(() => parseQueueDelayMs(bad), /0 до 2000/);
    }
  });

  it("sendAssessment supports cookieless X-Qwen-Token + CSRF and non-JSON error responses", async () => {
    initAuthToken();
    const seen = [];
    const res = await sendAssessment(
      { url: "https://staging.example.org/", scenarios: ["headers"] },
      {
        fetchImpl: async (url, init = {}) => {
          seen.push({ url, headers: init.headers });
          if (url === "/api/state") {
            return new Response(JSON.stringify({ csrf_token: "csrf-a1" }), { status: 200 });
          }
          return new Response(JSON.stringify({ results: [], findings: [], requests: 1 }), { status: 200 });
        },
      }
    );
    assert.equal(res.requests, 1);
    assert.equal(seen[0].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(seen[1].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(seen[1].headers["X-Qwen-CSRF"], "csrf-a1");

    // Non-JSON 502 HTML error response must not throw SyntaxError
    await assert.rejects(
      () =>
        sendAssessment(
          { url: "https://staging.example.org/", scenarios: ["headers"] },
          {
            fetchImpl: async (url) => {
              if (url === "/api/state") {
                return new Response(JSON.stringify({ csrf_token: "csrf-a1" }), { status: 200 });
              }
              return new Response("<html><body>502 Bad Gateway</body></html>", { status: 502 });
            },
          }
        ),
      (err) => {
        assert.equal(err.message, "Ошибка HTTP 502");
        assert.equal(err.status, 502);
        return true;
      }
    );

    // 403 on /api/state produces explicit session-token message
    await assert.rejects(
      () =>
        sendAssessment(
          { url: "https://staging.example.org/", scenarios: ["headers"] },
          {
            fetchImpl: async () => new Response("Forbidden", { status: 403 }),
          }
        ),
      /Не удалось получить токен сессии/
    );
  });

  it("assessment UI retest switches POST to GET for GET-only rules and never leaks retestFindingId", async () => {
    const sentPayloads = [];
    let activeResolvers = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-dom" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        return new Response(JSON.stringify({ ok: true, cancelling: false }), { status: 200 });
      }
      const body = JSON.parse(init.body);
      sentPayloads.push(body);
      if (sentPayloads.length === 1) {
        return new Response(
          JSON.stringify({
            requests: 1,
            results: [{ scenario: "headers", status: "finding", detail: "Находок: 1" }],
            findings: [
              {
                rule: "active.csp",
                severity: "medium",
                title: "HTML без CSP",
                evidence: "GET /",
                recommendation: "Add CSP",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Promise((resolve) => activeResolvers.push(resolve));
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));

    // Create an asset
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Submit initial active check that records active.csp finding
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    const savedBefore = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedBefore.report.findings.length, 1);
    assert.equal(savedBefore.report.findings[0].status, "open");

    // 1. Failing HTML5 URL validation during retest must NOT leak retestFindingId
    const urlInput = domEnv.byId.get("assessment-active-url");
    urlInput.value = "not-a-valid-url";
    const retestBtn = domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn");
    assert.ok(retestBtn);
    retestBtn.click();
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /корректный HTTP\(S\) URL/);

    // Fix URL, run an unrelated reflection check -> active.csp finding MUST remain 'open'
    urlInput.value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-active-parameter").value = "q";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 0));
    // While in flight, retest button must be disabled!
    assert.equal(
      domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").disabled,
      true
    );
    activeResolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 2,
          results: [{ scenario: "reflection", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await new Promise((r) => setTimeout(r, 10));

    const savedMid = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedMid.report.findings[0].status, "open");
    assert.equal(
      domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").disabled,
      false
    );

    // 2. Switch method to POST:json, then click retest on GET-only active.csp -> auto-switches to GET:query
    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "POST:json";
    methodEl.dispatchEvent(new Event("change"));
    const headersCb = domEnv.byId
      .get("assessment-active-form")
      .querySelectorAll('input[name="scenario"]')
      .find((c) => c.value === "headers");
    assert.equal(headersCb.disabled, true);

    domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").click();
    assert.equal(methodEl.value, "GET:query");
    assert.equal(headersCb.disabled, false);
    assert.equal(headersCb.checked, true);
    await new Promise((r) => setTimeout(r, 0));

    activeResolvers.shift()(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "headers", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await new Promise((r) => setTimeout(r, 10));

    const savedAfter = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedAfter.report.findings[0].status, "verified");
    assert.equal(sentPayloads[2].request_method, "GET");
    assert.deepEqual(sentPayloads[2].scenarios, ["headers"]);
  });

  it("assessment queue validates delay 0..2000, supports pause + cancel unlock, and resets method on asset switch", async () => {
    let runCalls = 0;
    let cancelCalls = 0;
    let resolveFirst = null;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-q" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        cancelCalls += 1;
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      runCalls += 1;
      return new Promise((resolve) => {
        resolveFirst = resolve;
      });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));

    const assetNameEl = domEnv.byId.get("assessment-asset-name");
    assetNameEl.value = "https://staging.example.org/a1";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    assetNameEl.value = "https://staging.example.org/a2";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "POST:json";
    methodEl.dispatchEvent(new Event("change"));
    const headersCb = domEnv.byId
      .get("assessment-active-form")
      .querySelectorAll('input[name="scenario"]')
      .find((c) => c.value === "headers");
    assert.equal(headersCb.disabled, true);

    const assetSelect = domEnv.byId.get("assessment-asset");
    assetSelect.value = assetSelect.children[0].value;
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(methodEl.value, "GET:query");
    assert.equal(headersCb.disabled, false);

    headersCb.checked = true;
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/a1/1\nhttps://staging.example.org/a1/2";
    domEnv.byId.get("assessment-active-delay").value = "3000";
    const startBtn = domEnv.byId.get("assessment-active-start-queue");
    startBtn.click();
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /0 до 2000 мс/);
    assert.equal(runCalls, 0);
    assert.equal(startBtn.disabled, false);

    domEnv.byId.get("assessment-active-delay").value = "0";
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelBtn = domEnv.byId.get("assessment-active-cancel-queue");
    const activeSubmitBtn = domEnv.byId.get("assessment-active-form").querySelector('button[type="submit"]');
    const accessSubmitBtn = domEnv.byId.get("assessment-access-form").querySelector('button[type="submit"]');

    startBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(runCalls, 1);
    assert.equal(startBtn.disabled, true);
    assert.equal(pauseBtn.disabled, false);
    assert.equal(cancelBtn.disabled, false);
    assert.equal(activeSubmitBtn.disabled, true);
    assert.equal(accessSubmitBtn.disabled, true);

    pauseBtn.click();
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, false);
    assert.equal(cancelBtn.disabled, false);

    resolveFirst(
      new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "headers", status: "clear", detail: "Находок: 0" }],
          findings: [],
        }),
        { status: 200 }
      )
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(runCalls, 1);

    cancelBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(cancelCalls, 1);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Серия отменена после 1 проверок/);
    assert.equal(startBtn.disabled, false);
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, true);
    assert.equal(cancelBtn.disabled, true);
    assert.equal(activeSubmitBtn.disabled, false);
    assert.equal(accessSubmitBtn.disabled, false);
  });

  it("syncs theme across tabs via utils.js storage listener and parses BOM/bounded JSON via readJsonFile", async () => {
    initAssessmentPage({ initAuth: false });
    const toggleBtn = domEnv.byId.get("assessment-theme-toggle");
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "dark");
    assert.equal(toggleBtn.getAttribute("aria-label"), "Включить светлую тему");

    // Cross-tab localStorage update via storage event syncs DOM and toggle button label
    domEnv.win.dispatchEvent({
      type: "storage",
      key: THEME_STORAGE_KEY,
      newValue: "light",
    });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "light");
    assert.equal(domEnv.doc.documentElement.dataset.theme, "light");
    assert.equal(toggleBtn.getAttribute("aria-label"), "Включить тёмную тему");

    // toggleTheme updates back to dark and persists to localStorage
    toggleTheme({ toggleBtn });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "dark");
    assert.equal(domEnv.localStore.getItem(THEME_STORAGE_KEY), "dark");

    // Standalone utils.js initTheme also binds clean listener
    initTheme({ toggleBtn });
    domEnv.win.dispatchEvent({ type: "storage", key: THEME_STORAGE_KEY, newValue: "light" });
    assert.equal(domEnv.doc.documentElement.getAttribute("data-theme"), "light");

    // readJsonFile strips UTF-8 BOM and enforces size limit
    const parsed = await readJsonFile({
      size: 16,
      async text() {
        return '\uFEFF{"version":1,"ok":true}';
      },
    });
    assert.deepEqual(parsed, { version: 1, ok: true });
    await assert.rejects(
      () =>
        readJsonFile(
          {
            size: 2049,
            async text() {
              return "{}";
            },
          },
          1024
        ),
      /1 КиБ/
    );
  });

  it("cancelAssessment sends X-Qwen-Token + X-Qwen-CSRF to POST /api/assessment/cancel", async () => {
    initAuthToken();
    const calls = [];
    const res = await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        calls.push({ url, method: init.method, headers: init.headers, body: init.body });
        if (url === "/api/state") {
          return new Response(JSON.stringify({ csrf_token: "csrf-cancel-1" }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      },
    });
    assert.deepEqual(res, { ok: true, cancelling: true });
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, "/api/assessment/cancel");
    assert.equal(calls[1].method, "POST");
    assert.equal(calls[1].headers["X-Qwen-Token"], "cookieless-tok");
    assert.equal(calls[1].headers["X-Qwen-CSRF"], "csrf-cancel-1");

    // Second call reuses captured CSRF token without extra /api/state fetch
    await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        calls.push({ url, method: init.method, headers: init.headers });
        return new Response(JSON.stringify({ ok: true, cancelling: false }), { status: 200 });
      },
    });
    assert.equal(calls.length, 3);
    assert.equal(calls[2].url, "/api/assessment/cancel");
    assert.equal(calls[2].headers["X-Qwen-CSRF"], "csrf-cancel-1");
  });

  it("renders inconclusive status cleanly and avoids false verified on inconclusive retest", async () => {
    const reportWithInconclusive = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 0,
          summary: "api",
          outcomes: [{ scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401" }],
        },
      ],
    });
    assert.equal(reportWithInconclusive.checks[0].outcomes[0].status, "inconclusive");

    let step = 0;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-inc" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      step += 1;
      if (step === 1) {
        return new Response(
          JSON.stringify({
            requests: 2,
            results: [{ scenario: "jwt_none", status: "finding", detail: "GET HTTP 200/200" }],
            findings: [
              {
                rule: "api.jwt-none",
                severity: "medium",
                title: "Unsigned JWT accepted",
                evidence: "GET /api/me",
                recommendation: "Reject alg=none",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          requests: 1,
          results: [{ scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 429; rate limited" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/me";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "jwt_none";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    // Retest returns inconclusive (HTTP 429) -> must display неопределённо and keep finding open
    domEnv.byId.get("assessment-findings").querySelector(".assessment-retest-btn").click();
    await new Promise((r) => setTimeout(r, 10));

    assert.match(domEnv.byId.get("assessment-api-results").textContent, /неопределённо/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /неопределённо · GET HTTP 429/);
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.findings[0].status, "open");
  });

  it("authenticates cookieless /assessment via BroadcastChannel in-memory and supports reauth banner on 403/missing token", async () => {
    // 1. Cookieless new tab without ?token= or sessionStorage recovers token from workbench peer in-memory only
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installAssessmentDom(domEnv);

    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.addEventListener("message", (ev) => {
      if (ev.data?.type === "auth-token-request") {
        peer.postMessage({
          type: "auth-token-response",
          requestId: ev.data.requestId,
          token: "peer-mem-token",
        });
      }
    });

    const sseHeadersSeen = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/events") {
        sseHeadersSeen.push(init.headers);
        return new Response("", { status: 200 });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-ok" }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 5));

    assert.equal(getAuthToken(), "peer-mem-token");
    assert.equal(domEnv.sessionStore.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(domEnv.localStore.getItem(TOKEN_STORAGE_KEY), null);
    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, true);
    assert.equal(sseHeadersSeen[0]["X-Qwen-Token"], "peer-mem-token");
    peer.close();

    // 2. When no peer responds in cookieless mode, auth banner opens and #assessment-reauth-form recovers
    teardownAssessmentPageForTest();
    resetTransportStateForTest();
    domEnv.restore();
    domEnv = installMockDom({ search: "", cookieEnabled: false });
    installAssessmentDom(domEnv);

    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        if (init.headers["X-Qwen-Token"] === "valid-manual-tok") {
          return new Response(JSON.stringify({ csrf_token: "csrf-reauth" }), { status: 200 });
        }
        return new Response(JSON.stringify({ error: "Forbidden" }), { status: 403 });
      }
      if (url === "/api/events") {
        sseHeadersSeen.push(init.headers);
        return new Response("", { status: 200 });
      }
      return new Response("{}", { status: 200 });
    };

    const pageNoPeer = initAssessmentPage({ initAuth: true });
    await pageNoPeer.syncReady;
    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, false);

    domEnv.byId.get("assessment-reauth-token-input").value = "valid-manual-tok";
    domEnv.byId.get("assessment-reauth-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(domEnv.byId.get("assessment-auth-banner").hidden, true);
    assert.equal(getAuthToken(), "valid-manual-tok");
    assert.equal(getCsrfToken(), "csrf-reauth");
    assert.equal(sseHeadersSeen.at(-1)["X-Qwen-Token"], "valid-manual-tok");
  });

  it("syncs source === 'chat' assessments live via SSE + BroadcastChannel, auto-creates asset, and deduplicates run_id", async () => {
    const encoder = new TextEncoder();
    const startedEvent = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://api.staging.example.org/v1/users?token=[REDACTED]",
      access_kind: null,
      scenarios: [],
      checks: ["json_exposure", "jwt_none"],
      status: "running",
      timestamp: "2026-12-06T12:10:00.000Z",
    };
    const finishedEvent = {
      run_id: "chat-run-42",
      source: "chat",
      mode: "api",
      url: "https://api.staging.example.org/v1/users",
      access_kind: null,
      scenarios: [],
      checks: ["json_exposure", "jwt_none"],
      results: [
        { scenario: "json_exposure", status: "finding", detail: "GET HTTP 200; JSON: да; подозрительных имён: 1" },
        { scenario: "jwt_none", status: "inconclusive", detail: "GET HTTP 401/401" },
      ],
      findings: [
        {
          rule: "api.sensitive-fields",
          severity: "info",
          title: "Ответ JSON содержит потенциально чувствительные поля",
          evidence: "GET /v1/users: HTTP 200; имена полей: password_hash",
          recommendation: "Ограничьте выдачу полей.",
        },
      ],
      requests: 2,
      status: "completed",
      error: null,
      timestamp: "2026-12-06T12:10:02.000Z",
    };
    const uiEvent = {
      ...finishedEvent,
      run_id: "ui-run-99",
      source: "ui",
    };

    const sseBody = new ReadableStream({
      start(controller) {
        controller.enqueue(
          encoder.encode(
            `event: assessment_started\ndata: ${JSON.stringify(startedEvent)}\n\n` +
              `event: assessment_finished\ndata: ${JSON.stringify(finishedEvent)}\n\n` +
              `event: assessment_finished\ndata: ${JSON.stringify(uiEvent)}\n\n`
          )
        );
        controller.close();
      },
    });

    globalThis.fetch = async (url) => {
      if (url === "/api/events") {
        return new Response(sseBody, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-sync" }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 20));

    // Also deliver the exact same run_id over BroadcastChannel -> must deduplicate cleanly
    const peer = new globalThis.BroadcastChannel("qwen-ui-tab-sync");
    peer.postMessage({
      type: "sse-assessment-event",
      eventName: "assessment_finished",
      payload: finishedEvent,
    });
    await new Promise((r) => setTimeout(r, 10));

    // Second chat run on same origin with path -> must match existing asset instead of creating duplicate
    peer.postMessage({
      type: "sse-assessment-event",
      eventName: "assessment_finished",
      payload: {
        ...finishedEvent,
        run_id: "chat-run-43",
        url: "https://api.staging.example.org/v2/profile",
        findings: [],
        results: [{ scenario: "jwt_none", status: "clear", detail: "GET HTTP 200/401" }],
      },
    });
    await new Promise((r) => setTimeout(r, 10));
    peer.close();

    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.assets.length, 1);
    assert.equal(saved.report.assets[0].name, "https://api.staging.example.org");
    assert.equal(saved.report.findings.length, 1);
    assert.equal(saved.report.findings[0].rule, "api.sensitive-fields");
    assert.equal(saved.report.checks.length, 2);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /api\.sensitive-fields/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /неопределённо · GET HTTP 401\/401/);
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /Синхронизация из чата/);
    assert.deepEqual(
      findMatchingAsset(saved.report.assets, "https://api.staging.example.org/other")?.id,
      saved.report.assets[0].id
    );
    assert.ok(normalizeChatAssessmentEvent(finishedEvent));
  });

  it("preserves credentials and bodies on validation/400/409 errors, validates MAX_CHECKS on access/api forms, and syncs rename + delay + in-memory profiles", async () => {
    let runMode = "400";
    const apiPayloads = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-p1" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      apiPayloads.push(JSON.parse(init.body));
      if (runMode === "400") {
        return new Response(JSON.stringify({ error: "Плохой запрос теста" }), { status: 400 });
      }
      if (runMode === "409") {
        return new Response(JSON.stringify({ error: "Другая проверка уже выполняется." }), { status: 409 });
      }
      return new Response(
        JSON.stringify({
          requests: 2,
          results: [{ scenario: "rate_limit", status: "clear", detail: "OK" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/v1";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/v1");
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/v1");
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/v1");

    // Rename asset syncs all three URL inputs
    domEnv.win.prompt = () => "https://staging.example.org/v2";
    domEnv.byId.get("assessment-rename-asset").click();
    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/v2");
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/v2");
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/v2");

    // Sync delay across active, access, and api forms
    const apiDelay = domEnv.byId.get("assessment-api-delay");
    apiDelay.value = "450";
    apiDelay.dispatchEvent({ type: "input" });
    assert.equal(domEnv.byId.get("assessment-active-delay").value, "450");
    assert.equal(domEnv.byId.get("assessment-access-delay").value, "450");

    // In-memory credential profiles (Admin / User A / User B) never touch sessionStorage/localStorage
    const roleSelect = domEnv.byId.get("assessment-profile-role");
    roleSelect.value = "admin";
    domEnv.byId.get("assessment-profile-auth").value = "Bearer admin-mem-tok";
    domEnv.byId.get("assessment-profile-cookie").value = "sid=admin-mem";
    domEnv.byId.get("assessment-profile-save").click();

    roleSelect.value = "user_a";
    roleSelect.dispatchEvent({ type: "change" });
    assert.equal(domEnv.byId.get("assessment-profile-auth").value, "");
    domEnv.byId.get("assessment-profile-auth").value = "Bearer userA-mem-tok";
    domEnv.byId.get("assessment-profile-save").click();

    roleSelect.value = "user_b";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-auth").value = "Bearer userB-mem-tok";
    domEnv.byId.get("assessment-profile-save").click();

    const dumpedSession = JSON.stringify([...domEnv.sessionStore._map.entries()]);
    const dumpedLocal = JSON.stringify([...domEnv.localStore._map.entries()]);
    assert.equal(dumpedSession.includes("admin-mem-tok"), false);
    assert.equal(dumpedSession.includes("userA-mem-tok"), false);
    assert.equal(dumpedLocal.includes("admin-mem-tok"), false);

    // Apply User A to single forms and User A/B to access form
    roleSelect.value = "user_a";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-apply-single").click();
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    domEnv.byId.get("assessment-profile-apply-owner").click();
    assert.equal(domEnv.byId.get("assessment-access-owner-auth").value, "Bearer userA-mem-tok");

    roleSelect.value = "user_b";
    roleSelect.dispatchEvent({ type: "change" });
    domEnv.byId.get("assessment-profile-apply-other").click();
    assert.equal(domEnv.byId.get("assessment-access-other-auth").value, "Bearer userB-mem-tok");

    // Conditional hints & non-wipe on validation / 400 / 409 on #assessment-api-form
    domEnv.byId.get("assessment-api-method").value = "PATCH";
    domEnv.byId.get("assessment-api-cookie").value = "sid=temp";
    domEnv.byId.get("assessment-api-headers").value = "X-API-Key: k1\nX-Tenant-ID: t9";
    domEnv.byId.get("assessment-api-json-body").value = '{"filter":{"name":"ok"}}';
    domEnv.byId.get("assessment-api-field").value = "filter.name";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "jwt_none" || cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").dispatchEvent({ type: "change" });
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /очистите поле Cookie/i);
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /PATCH/);

    // 400 error must NOT wipe credentials or body
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));
    assert.match(domEnv.byId.get("assessment-api-message").textContent, /Плохой запрос теста/);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    assert.equal(domEnv.byId.get("assessment-api-cookie").value, "sid=temp");
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, '{"filter":{"name":"ok"}}');
    assert.equal(domEnv.byId.get("assessment-api-headers").value, "X-API-Key: k1\nX-Tenant-ID: t9");

    // 409 error must NOT wipe credentials or body
    runMode = "409";
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));
    assert.match(domEnv.byId.get("assessment-api-message").textContent, /уже выполняется/);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, '{"filter":{"name":"ok"}}');

    // 200 run sends custom_headers + request_method + delay_ms and retains creds until explicit Clear Secrets
    runMode = "200";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));
    const okPayload = apiPayloads.at(-1);
    assert.equal(okPayload.request_method, "PATCH");
    assert.deepEqual(okPayload.custom_headers, { "X-API-Key": "k1", "X-Tenant-ID": "t9" });
    assert.equal(okPayload.delay_ms, 450);
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "Bearer userA-mem-tok");

    // Explicit "Очистить секреты" clears all credentials & in-memory profiles
    domEnv.byId.get("assessment-clear-secrets").click();
    assert.equal(domEnv.byId.get("assessment-api-authorization").value, "");
    assert.equal(domEnv.byId.get("assessment-access-owner-auth").value, "");
    assert.equal(domEnv.byId.get("assessment-access-other-auth").value, "");
    assert.match(domEnv.byId.get("assessment-profiles-status").textContent, /Admin: пусто · User A: пусто · User B: пусто/);

    // MAX_CHECKS displays explicit error on access-form and api-form
    const fullReport = {
      version: 1,
      assets: [{ id: "a-full", name: "https://staging.example.org", scope: "" }],
      findings: [],
      checks: Array.from({ length: MAX_CHECKS }, () => ({
        assetId: "a-full",
        kind: "http",
        at: "2026-12-06T12:00:00.000Z",
        count: 0,
        summary: "",
        outcomes: [],
      })),
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: fullReport, assetId: "a-full" }));
    teardownAssessmentPageForTest();
    initAssessmentPage({ initAuth: false });
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/api/items/1";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    assert.equal(domEnv.byId.get("assessment-access-message").dataset.error, "true");
    assert.match(domEnv.byId.get("assessment-access-message").textContent, new RegExp(`до ${MAX_CHECKS}`));

    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/items";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    assert.equal(domEnv.byId.get("assessment-api-message").dataset.error, "true");
    assert.match(domEnv.byId.get("assessment-api-message").textContent, new RegExp(`до ${MAX_CHECKS}`));
  });

  it("supports #assessment-access-form P1 fields, OpenAPI import autofill, SCOPE.md viewer, and checkedReport > 8 outcomes", async () => {
    // 1. checkedReport allows > 8 outcomes (up to MAX_OUTCOMES) and preserves non-secret metadata
    const bigOutcomes = Object.keys({
      headers: 1,
      cors: 1,
      reflection: 1,
      redirect: 1,
      sql_error: 1,
      header_injection: 1,
      template: 1,
      trace: 1,
      json_exposure: 1,
      graphql_schema: 1,
      jwt_none: 1,
      rate_limit: 1,
    }).map((scenario) => ({ scenario, status: "clear", detail: "OK" }));
    assert.ok(bigOutcomes.length > 8 && bigOutcomes.length <= MAX_OUTCOMES);
    const parsedBig = checkedReport({
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.rate-limit-missing",
          severity: "low",
          title: "Missing rate limit",
          evidence: "GET /api/items",
          recommendation: "Add limits",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          target_url: "https://staging.example.org/api/items?token=secret123",
          method: "GET",
          checks: ["rate_limit"],
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "many checks",
          outcomes: bigOutcomes,
        },
      ],
    });
    assert.equal(parsedBig.checks[0].outcomes.length, 12);
    assert.equal(parsedBig.findings[0].target_url, "https://staging.example.org/api/items?token=%5BREDACTED%5D");

    const seenCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      seenCalls.push({ url, method: init.method || "GET", headers: init.headers, body: init.body ? JSON.parse(init.body) : null });
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-oa" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      if (url === "/api/scope") {
        return new Response(
          JSON.stringify({
            content: [
              "# Scope",
              "## Разрешённые цели",
              "- https://staging.example.org/api",
              "## Разрешённые изменения",
              "- https://staging.example.org/api/orders/101",
              "## Разрешённые локальные адреса",
              "- 127.0.0.1",
            ].join("\n"),
            dirty_since_session: true,
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/openapi-parse") {
        return new Response(
          JSON.stringify({
            format: "openapi3",
            spec_version: "3.0.1",
            title: "Orders API",
            api_version: "1.0",
            endpoints: [
              {
                path: "/api/orders/101",
                method: "PUT",
                url: "https://staging.example.org/api/orders/101",
                summary: "Update order",
                requires_auth: true,
                deprecated: false,
                query_params: ["expand"],
                sample_query: "expand=items",
                request_content_type: "application/json",
                sample_body: { status: "shipped", note: "ok" },
                request_fields: ["status", "note"],
              },
            ],
            warnings: [],
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/run") {
        return new Response(
          JSON.stringify({
            requests: 3,
            results: [{ scenario: "access", status: "finding", detail: "HTTP 200" }],
            findings: [
              {
                rule: "active.access-comparison",
                severity: "medium",
                title: "Cross-ID BOLA",
                evidence: "PUT /api/orders/101",
                recommendation: "Check ownership",
              },
            ],
            comparison: [
              { role: "owner", status: 200, bytes: 42 },
              { role: "other", status: 200, bytes: 42 },
              { role: "unauth", status: 401, bytes: 12 },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // SCOPE.md collapsible viewer
    const scopeViewer = domEnv.byId.get("assessment-scope-viewer");
    scopeViewer.open = true;
    scopeViewer.dispatchEvent({ type: "toggle" });
    await new Promise((r) => setTimeout(r, 15));
    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /https:\/\/staging\.example\.org\/api/);
    assert.match(domEnv.byId.get("assessment-scope-mutations").textContent, /https:\/\/staging\.example\.org\/api\/orders\/101/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, false);
    assert.match(domEnv.byId.get("assessment-scope-private").textContent, /127\.0\.0\.1/);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, false);
    assert.equal(domEnv.byId.get("assessment-scope-dirty-hint").hidden, false);

    // OpenAPI import & autofill into API, Active, and Access forms
    domEnv.byId.get("assessment-openapi-spec").value = '{"openapi":"3.0.1"}';
    domEnv.byId.get("assessment-openapi-base-url").value = "https://staging.example.org";
    domEnv.byId.get("assessment-openapi-parse").click();
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(domEnv.byId.get("assessment-openapi-results").hidden, false);
    assert.match(domEnv.byId.get("assessment-openapi-endpoint-info").textContent, /Update order/);

    domEnv.byId.get("assessment-openapi-fill-api").click();
    assert.equal(domEnv.byId.get("assessment-api-url").value, "https://staging.example.org/api/orders/101");
    assert.equal(domEnv.byId.get("assessment-api-method").value, "PUT");
    assert.match(domEnv.byId.get("assessment-api-json-body").value, /"status": "shipped"/);
    assert.equal(domEnv.byId.get("assessment-api-field").value, "status");
    assert.match(domEnv.byId.get("assessment-api-hints").textContent, /может изменить состояние цели/);
    assert.equal(
      domEnv.byId.get("assessment-api-hints").textContent.includes("Разрешённые изменения"),
      false
    );

    domEnv.byId.get("assessment-openapi-fill-active").click();
    assert.equal(domEnv.byId.get("assessment-active-url").value, "https://staging.example.org/api/orders/101?expand=items");
    assert.equal(domEnv.byId.get("assessment-active-method").value, "PUT:json");

    domEnv.byId.get("assessment-openapi-fill-access").click();
    assert.equal(domEnv.byId.get("assessment-access-url").value, "https://staging.example.org/api/orders/101");
    assert.equal(domEnv.byId.get("assessment-access-method").value, "PUT");
    assert.match(domEnv.byId.get("assessment-access-body").value, /"status": "shipped"/);

    // Submit #assessment-access-form with P1 fields (other_url, include_unauth, request_method, body)
    domEnv.byId.get("assessment-access-other-url").value = "https://staging.example.org/api/orders/102";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer tok-owner";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer tok-other";
    domEnv.byId.get("assessment-access-include-unauth").checked = true;
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 15));

    const runCall = seenCalls.find((c) => c.url === "/api/assessment/run");
    assert.ok(runCall);
    assert.equal(runCall.body.mode, "access");
    assert.equal(runCall.body.access_kind, "object");
    assert.equal(runCall.body.request_method, "PUT");
    assert.equal(runCall.body.other_url, "https://staging.example.org/api/orders/102");
    assert.equal(runCall.body.include_unauth, true);
    assert.equal(runCall.body.parameter_location, "json");
    assert.match(domEnv.byId.get("assessment-access-results").textContent, /owner HTTP 200 \(42 Б\)/);
  });

  it("deduplicates findings by endpoint/method without storing secrets and supports api.* & access retests", async () => {
    const runHistory = [];
    let nextResponseQueue = [
      // 1. GET /api/users -> rate-limit finding
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 2. POST /api/users -> same rule/title/evidence, different method -> MUST NOT collapse!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 3. GET /api/orders -> same rule/title/evidence/method, different URL -> MUST NOT collapse!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "finding", detail: "Missing" }],
        findings: [
          {
            rule: "api.rate-limit-missing",
            severity: "low",
            title: "No rate limit",
            evidence: "No X-RateLimit header",
            recommendation: "Add rate limit",
          },
        ],
      },
      // 4. Retest finding #1 (GET /api/users) -> clear -> verified!
      {
        requests: 4,
        results: [{ scenario: "rate_limit", status: "clear", detail: "OK" }],
        findings: [],
      },
      // 5. Access comparison function finding (BFLA)
      {
        requests: 2,
        results: [{ scenario: "access", status: "finding", detail: "HTTP 200/200" }],
        findings: [
          {
            rule: "active.function-access",
            severity: "medium",
            title: "BFLA on admin export",
            evidence: "POST /api/admin/export",
            recommendation: "Check role",
          },
        ],
      },
      // 6. Retest BFLA finding -> clear -> verified!
      {
        requests: 2,
        results: [{ scenario: "access", status: "clear", detail: "HTTP 200/403" }],
        findings: [],
      },
    ];

    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-dedup" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      runHistory.push(JSON.parse(init.body));
      return new Response(JSON.stringify(nextResponseQueue.shift()), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const apiForm = domEnv.byId.get("assessment-api-form");
    for (const cb of apiForm.querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "rate_limit";
    }
    domEnv.byId.get("assessment-api-authorization").value = "Bearer ultra-secret-tok";

    // Run 1: GET /api/users
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/users";
    domEnv.byId.get("assessment-api-method").value = "GET";
    apiForm.requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    // Run 2: POST /api/users
    domEnv.byId.get("assessment-api-method").value = "POST";
    apiForm.requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    // Run 3: GET /api/orders
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/orders";
    domEnv.byId.get("assessment-api-method").value = "GET";
    apiForm.requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    const savedMid = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedMid.report.findings.length, 3);
    // Stored metadata must never contain secrets
    const serializedFindings = JSON.stringify(savedMid.report.findings);
    assert.equal(serializedFindings.includes("ultra-secret-tok"), false);
    assert.equal(savedMid.report.findings[0].target_url, "https://staging.example.org/api/users");
    assert.equal(savedMid.report.findings[0].method, "GET");
    assert.equal(savedMid.report.findings[1].method, "POST");
    assert.equal(savedMid.report.findings[2].target_url, "https://staging.example.org/api/orders");

    // Retest finding #1 (GET /api/users) while form currently holds GET /api/orders -> restores /api/users & GET!
    const retestBtns = domEnv.byId.get("assessment-findings").querySelectorAll(".assessment-retest-btn");
    assert.equal(retestBtns.length, 3);
    retestBtns[0].click();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(runHistory[3].url, "https://staging.example.org/api/users");
    assert.equal(runHistory[3].request_method, "GET");
    assert.equal(runHistory[3].authorization, "Bearer ultra-secret-tok");
    const savedAfterApiRetest = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(savedAfterApiRetest.report.findings[0].status, "verified");
    assert.equal(savedAfterApiRetest.report.findings[1].status, "open");

    // Access comparison (function / BFLA) finding -> retest targets #assessment-access-form and verifies!
    domEnv.byId.get("assessment-access-kind").value = "function";
    domEnv.byId.get("assessment-access-method").value = "POST";
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/api/admin/export";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer admin-tok";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer user-tok";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    // Change access-url/kind away, then click retest on active.function-access finding (sorted first because medium > low)
    domEnv.byId.get("assessment-access-kind").value = "object";
    domEnv.byId.get("assessment-access-method").value = "GET";
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/other";
    const allRetests = domEnv.byId.get("assessment-findings").querySelectorAll(".assessment-retest-btn");
    allRetests[0].click();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(runHistory[5].mode, "access");
    assert.equal(runHistory[5].access_kind, "function");
    assert.equal(runHistory[5].request_method, "POST");
    assert.equal(runHistory[5].url, "https://staging.example.org/api/admin/export");
    const savedFinal = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    const bflaFinding = savedFinal.report.findings.find((f) => f.rule === "active.function-access");
    assert.equal(bflaFinding?.status, "verified");

    // Helper unit assertions for custom headers & scope parsing
    assert.deepEqual(parseCustomHeadersInput("X-API-Key: abc\nX-Tenant-ID: t1"), {
      "X-API-Key": "abc",
      "X-Tenant-ID": "t1",
    });
    assert.throws(() => parseCustomHeadersInput("Host: evil.invalid"), /запрещён/);
    assert.deepEqual(
      parseScopeSections("## Разрешённые цели\n- https://a.test\n## Разрешённые изменения\n- https://a.test/post"),
      { targets: ["https://a.test"], mutations: ["https://a.test/post"], privateIps: [] }
    );
    assert.notEqual(
      buildFindingDedupKey({ source: "active", rule: "r", title: "t", evidence: "e", method: "GET", target_url: "https://a.test/1" }),
      buildFindingDedupKey({ source: "active", rule: "r", title: "t", evidence: "e", method: "POST", target_url: "https://a.test/1" })
    );
    const customAccess = buildAccessPayload({
      accessKind: "object",
      requestMethod: "PATCH",
      url: "https://a.test/1",
      otherUrl: "https://a.test/2",
      body: '{"x":1}',
      includeUnauth: true,
    });
    assert.equal(customAccess.parameter_location, "json");
    assert.equal(customAccess.other_url, "https://a.test/2");
    const customApi = buildApiPayload({
      url: "https://a.test/items",
      requestMethod: "PUT",
      checks: ["openapi_inventory"],
      openapiSpec: '{"openapi":"3.0.0"}',
      customHeaders: '{"X-API-Key":"v"}',
    });
    assert.equal(customApi.request_method, "PUT");
    assert.deepEqual(customApi.custom_headers, { "X-API-Key": "v" });
    assert.equal(customApi.openapi_spec, '{"openapi":"3.0.0"}');
  });

  it("loads /api/assessment/catalog dynamically and merges new API checks/rules cleanly", async () => {
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-cat" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") {
        return new Response(
          JSON.stringify({
            version: 2,
            api: {
              checks: ["rate_limit", "custom_future_probe"],
              labels: { custom_future_probe: "Будущая проверка" },
              rules: { custom_future_probe: ["api.custom-future"] },
            },
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(getRetestScenario("api.custom-future"), "custom_future_probe");
    const checkboxes = domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]');
    assert.ok(checkboxes.some((cb) => cb.value === "custom_future_probe"));
  });

  it("updates open SCOPE.md viewer cleanly on controller-wrapped SSE scope events", async () => {
    const encoder = new TextEncoder();
    const sseScopeEvent = {
      state_seq: 9,
      scope: {
        content: [
          "## Разрешённые цели",
          "- https://live-sse.example.org/api",
          "## Разрешённые изменения",
          "- https://live-sse.example.org/api/items",
        ].join("\n"),
        dirty_since_session: true,
      },
    };
    const sseBody = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode(`event: scope\ndata: ${JSON.stringify(sseScopeEvent)}\n\n`));
        controller.close();
      },
    });
    globalThis.fetch = async (url) => {
      if (url === "/api/events") {
        return new Response(sseBody, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      if (url === "/api/scope") {
        return new Response(JSON.stringify({ content: "", dirty_since_session: false }), { status: 200 });
      }
      return new Response(JSON.stringify({ csrf_token: "csrf-scope" }), { status: 200 });
    };

    const scopeViewer = domEnv.byId.get("assessment-scope-viewer");
    scopeViewer.open = true;
    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 20));

    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /https:\/\/live-sse\.example\.org\/api/);
    assert.match(domEnv.byId.get("assessment-scope-mutations").textContent, /https:\/\/live-sse\.example\.org\/api\/items/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, false);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, true);
    assert.equal(domEnv.byId.get("assessment-scope-dirty-hint").hidden, false);

    domEnv.byId.get("assessment-scope-refresh").click();
    await new Promise((r) => setTimeout(r, 20));
    assert.match(domEnv.byId.get("assessment-scope-targets").textContent, /Не ограничено/);
    assert.equal(domEnv.byId.get("assessment-scope-mutations-wrap").hidden, true);
    assert.equal(domEnv.byId.get("assessment-scope-private-wrap").hidden, true);
  });

  it("preserves and renders non-error detail, diagnostics, comparison, and OWASP/CWE across asset switches & checkedReport", async () => {
    // 1. checkedReport preserves diagnostics (including status: null), comparison, spec_summary, method, owasp_api, cwe
    // and strips unexpected keys / redacts query secrets in path
    const reportObj = {
      version: 1,
      assets: [
        { id: "a1", name: "https://staging.example.org", scope: "" },
        { id: "a2", name: "https://other.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "high",
          title: "BOPLA",
          evidence: "POST /api/users",
          recommendation: "Allowlist",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
          method: "POST",
          target_url: "https://staging.example.org/api/users",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "active",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          method: "POST",
          summary: "https://staging.example.org/api/users; запросов: 2",
          spec_summary: { title: "Users API", api_version: "1.2", endpoint_count: 5 },
          comparison: [
            { role: "owner", method: "GET", url: "https://staging.example.org/api/orders/1", status: 200, bytes: 80, sha256: "abc123def456" },
          ],
          outcomes: [
            {
              scenario: "headers",
              status: "clear",
              detail: "Все обязательные заголовки присутствуют",
              diagnostics: {
                method: "GET",
                path: "/api/users?token=leak123",
                status: 200,
                content_type: "application/json",
                bytes: 80,
                duration_ms: 9,
                owasp_api: "API8:2023",
                cwe: "CWE-693",
                secret_leak: "should-be-stripped",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 80,
                  probe_status: 200,
                  probe_bytes: 112,
                  added_keys: ["role"],
                  removed_keys: [],
                  changed_keys: ["updated_at"],
                },
              },
            },
            {
              scenario: "reflection",
              status: "error",
              detail: "Таймаут соединения",
              diagnostics: {
                method: "GET",
                path: "/search",
                status: null,
                content_type: "",
                bytes: 0,
                duration_ms: 5000,
                owasp_api: "API8:2023",
                cwe: "CWE-79",
              },
            },
          ],
        },
      ],
    };
    const validated = checkedReport(reportObj);
    assert.equal(validated.findings[0].owasp_api, "API3:2023");
    assert.equal(validated.findings[0].cwe, "CWE-915");
    assert.equal(validated.checks[0].method, "POST");
    assert.equal(validated.checks[0].spec_summary.title, "Users API");
    assert.equal(validated.checks[0].comparison[0].sha256, "abc123def456");
    assert.equal(validated.checks[0].outcomes[0].diagnostics.path, "/api/users?token=%5BREDACTED%5D");
    assert.equal(validated.checks[0].outcomes[0].diagnostics.secret_leak, undefined);
    assert.deepEqual(validated.checks[0].outcomes[0].diagnostics.baseline_vs_probe.added_keys, ["role"]);
    assert.equal(validated.checks[0].outcomes[1].diagnostics.status, null);

    // 2. normalizeChatAssessmentEvent preserves diagnostics, comparison, spec_summary, method, owasp_api, cwe
    const normChat = normalizeChatAssessmentEvent({
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/users",
      method: "POST",
      requests: 2,
      results: [
        {
          scenario: "mass_assignment",
          status: "finding",
          detail: "Добавлено поле role",
          diagnostics: {
            method: "POST",
            path: "/api/users",
            status: 200,
            content_type: "application/json",
            bytes: 128,
            duration_ms: 11,
            owasp_api: "API3:2023",
            cwe: "CWE-915",
            baseline_vs_probe: {
              baseline_status: 200,
              baseline_bytes: 96,
              probe_status: 200,
              probe_bytes: 128,
              added_keys: ["role"],
              removed_keys: [],
              changed_keys: [],
            },
          },
        },
      ],
      findings: [
        {
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA",
          evidence: "role accepted",
          recommendation: "Allowlist",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
        },
      ],
      comparison: reportObj.checks[0].comparison,
      spec_summary: reportObj.checks[0].spec_summary,
      timestamp: "2026-12-06T12:00:00.000Z",
    });
    assert.equal(normChat.method, "POST");
    assert.equal(normChat.outcomes[0].diagnostics.owasp_api, "API3:2023");
    assert.equal(normChat.findings[0].cwe, "CWE-915");
    assert.equal(normChat.comparison.length, 1);
    assert.equal(normChat.spec_summary.endpoint_count, 5);

    // 2b. normalizeChatAssessmentEvent forwards full retest metadata (mode, parameter, parameter_location, field, other_url, include_unauth)
    const chatRetestNorm = normalizeChatAssessmentEvent({
      source: "chat",
      mode: "api",
      url: "https://staging.example.org/api/orders/1?api_key=leak-chat-1",
      parameter: "order.status",
      parameter_location: "json",
      field: "role",
      access_kind: "object",
      other_url: "https://staging.example.org/api/orders/2?token=leak-chat-2",
      include_unauth: true,
      checks: ["mass_assignment"],
      requests: 3,
      results: [{ scenario: "mass_assignment", status: "finding", detail: "Accepted extra field" }],
      findings: [
        {
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA from chat",
          evidence: "role field modified",
          recommendation: "Enforce allowlist",
        },
      ],
      timestamp: "2026-12-06T12:05:00.000Z",
    });
    assert.equal(chatRetestNorm.findings.length, 1);
    assert.equal(chatRetestNorm.findings[0].method, "POST");
    assert.equal(chatRetestNorm.findings[0].parameter, "order.status");
    assert.equal(chatRetestNorm.findings[0].parameter_location, "json");
    assert.equal(chatRetestNorm.findings[0].field, "role");
    assert.equal(chatRetestNorm.findings[0].access_kind, "object");
    assert.equal(
      chatRetestNorm.findings[0].other_url,
      "https://staging.example.org/api/orders/2?token=%5BREDACTED%5D"
    );
    assert.equal(chatRetestNorm.findings[0].include_unauth, true);
    assert.deepEqual(chatRetestNorm.findings[0].checks, ["mass_assignment"]);

    // 3. UI renders clear/finding detail + diagnostics + comparison in active/history panels and preserves across asset switches
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-p2" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      return new Response(
        JSON.stringify({
          requests: 2,
          method: "POST",
          results: [
            {
              scenario: "headers",
              status: "clear",
              detail: "Заголовки в порядке (clear detail)",
              diagnostics: {
                method: "GET",
                path: "/api/items",
                status: 200,
                content_type: "application/json",
                bytes: 64,
                duration_ms: 5,
                owasp_api: "API8:2023",
                cwe: "CWE-693",
              },
            },
            {
              scenario: "reflection",
              status: "finding",
              detail: "Маркер отражён (finding detail)",
              diagnostics: {
                method: "POST",
                path: "/api/items",
                status: 200,
                content_type: "text/html",
                bytes: 256,
                duration_ms: 14,
                owasp_api: "API8:2023",
                cwe: "CWE-79",
                baseline_vs_probe: {
                  baseline_status: 200,
                  baseline_bytes: 210,
                  probe_status: 200,
                  probe_bytes: 256,
                  added_keys: ["debug_html"],
                  removed_keys: [],
                  changed_keys: [],
                },
              },
            },
          ],
          findings: [
            {
              rule: "active.reflection",
              severity: "medium",
              title: "XSS reflection",
              evidence: "POST /api/items",
              recommendation: "Escape HTML",
              owasp_api: "API8:2023",
              cwe: "CWE-79",
            },
          ],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));

    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });
    domEnv.byId.get("assessment-asset-name").value = "https://other.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Switch back to first asset and run active check
    const assetSelect = domEnv.byId.get("assessment-asset");
    const firstAssetId = assetSelect.children[0].value;
    const secondAssetId = assetSelect.children[1].value;
    assetSelect.value = firstAssetId;
    assetSelect.dispatchEvent(new Event("change"));

    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/api/items";
    domEnv.byId.get("assessment-active-parameter").value = "q";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "headers" || cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 15));

    const activeResultsText = domEnv.byId.get("assessment-active-results").textContent;
    assert.match(activeResultsText, /Заголовки в порядке \(clear detail\)/);
    assert.match(activeResultsText, /Маркер отражён \(finding detail\)/);
    assert.match(activeResultsText, /debug_html/);
    assert.match(activeResultsText, /API8:2023/);
    assert.match(activeResultsText, /CWE-79/);

    // History displays detail for ALL statuses (clear AND finding!)
    const historyBeforeSwitch = domEnv.byId.get("assessment-history").textContent;
    assert.match(historyBeforeSwitch, /без срабатываний · Заголовки в порядке \(clear detail\)/);
    assert.match(historyBeforeSwitch, /находка · Маркер отражён \(finding detail\)/);
    assert.match(historyBeforeSwitch, /debug_html/);

    // Switch to asset 2 then back to asset 1 -> history details and diagnostics MUST survive!
    assetSelect.value = secondAssetId;
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(domEnv.byId.get("assessment-history").children.length, 0);

    assetSelect.value = firstAssetId;
    assetSelect.dispatchEvent(new Event("change"));
    const historyAfterSwitch = domEnv.byId.get("assessment-history").textContent;
    assert.match(historyAfterSwitch, /Заголовки в порядке \(clear detail\)/);
    assert.match(historyAfterSwitch, /Маркер отражён \(finding detail\)/);
    assert.match(historyAfterSwitch, /debug_html/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /API8:2023/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /CWE-79/);
  });

  it("filters findings by OWASP API, source, status, and severity and resets filters on asset switch", async () => {
    const seededReport = {
      version: 1,
      assets: [
        { id: "a1", name: "https://api.example.org", scope: "" },
        { id: "a2", name: "https://second.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f1",
          assetId: "a1",
          source: "active",
          rule: "active.access-comparison",
          severity: "high",
          title: "BOLA Finding",
          evidence: "GET /orders/1",
          recommendation: "Check authz",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
          owasp_api: "API1:2023",
          cwe: "CWE-639",
        },
        {
          id: "f2",
          assetId: "a1",
          source: "active",
          rule: "api.mass-assignment",
          severity: "medium",
          title: "BOPLA Finding",
          evidence: "PATCH /users",
          recommendation: "Allowlist",
          status: "verified",
          updatedAt: "2026-12-06T12:01:00.000Z",
          owasp_api: "API3:2023",
          cwe: "CWE-915",
        },
        {
          id: "f3",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          title: "Manual Finding",
          evidence: "Manual review",
          recommendation: "Review",
          status: "fixed",
          updatedAt: "2026-12-06T12:02:00.000Z",
        },
      ],
      checks: [],
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));
    initAssessmentPage({ initAuth: false });

    const findingsList = domEnv.byId.get("assessment-findings");
    const owaspEl = domEnv.byId.get("assessment-owasp-filter");
    const sourceEl = domEnv.byId.get("assessment-source-filter");
    const statusEl = domEnv.byId.get("assessment-status-filter");
    const severityEl = domEnv.byId.get("assessment-severity-filter");

    assert.equal(findingsList.children.length, 3);
    const owaspOpts = owaspEl.children.map((o) => o.value);
    assert.deepEqual(owaspOpts, ["all", "API1:2023", "API3:2023"]);

    // Filter by OWASP API
    owaspEl.value = "API1:2023";
    owaspEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /BOLA Finding/);

    // Reset OWASP, filter by source === 'manual'
    owaspEl.value = "all";
    owaspEl.dispatchEvent(new Event("change"));
    sourceEl.value = "manual";
    sourceEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /Manual Finding/);

    // Reset source, filter by status === 'verified'
    sourceEl.value = "all";
    sourceEl.dispatchEvent(new Event("change"));
    statusEl.value = "verified";
    statusEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 1);
    assert.match(findingsList.textContent, /BOPLA Finding/);

    // Combine conflicting severity filter -> empty message
    severityEl.value = "critical";
    severityEl.dispatchEvent(new Event("change"));
    assert.equal(findingsList.children.length, 0);
    assert.equal(domEnv.byId.get("assessment-findings-empty").hidden, false);
    assert.match(domEnv.byId.get("assessment-findings-empty").textContent, /По выбранным фильтрам находок нет/);

    // Switch asset -> resets all filters back to "all"
    const assetSelect = domEnv.byId.get("assessment-asset");
    assetSelect.value = "a2";
    assetSelect.dispatchEvent(new Event("change"));
    assert.equal(severityEl.value, "all");
    assert.equal(owaspEl.value, "all");
    assert.equal(sourceEl.value, "all");
    assert.equal(statusEl.value, "all");
  });

  it("renders diagnostics/comparison/spec_summary in access & api panels, preserves across JSON round-trip, and rejects malformed P2 metadata", async () => {
    // Reject malformed P2 fields in checkedReport
    const baseValid = {
      version: 1,
      assets: [{ id: "a1", name: "https://api.example.org", scope: "" }],
      findings: [],
      checks: [],
    };
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          findings: [
            {
              id: "f1",
              assetId: "a1",
              source: "active",
              rule: "api.jwt-none",
              severity: "high",
              title: "JWT",
              evidence: "ev",
              recommendation: "",
              status: "open",
              updatedAt: "2026-12-06T12:00:00.000Z",
              owasp_api: { bad: true },
            },
          ],
        }),
      /версии 1/
    );
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "ok",
              outcomes: [{ scenario: "headers", status: "clear", detail: "ok", diagnostics: "bad" }],
            },
          ],
        }),
      /версии 1/
    );
    assert.throws(
      () =>
        checkedReport({
          ...baseValid,
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "ok",
              outcomes: [],
              comparison: ["bad-entry"],
            },
          ],
        }),
      /версии 1/
    );

    let step = 0;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") return new Response(JSON.stringify({ csrf_token: "csrf-panels" }), { status: 200 });
      if (url === "/api/events") return new Response("", { status: 200 });
      if (url === "/api/assessment/catalog") return new Response("{}", { status: 200 });
      step += 1;
      if (step === 1) {
        // Access comparison run
        return new Response(
          JSON.stringify({
            requests: 2,
            method: "GET",
            comparison: [
              { role: "owner", method: "GET", url: "https://api.example.org/orders/1", status: 200, bytes: 77, sha256: "1122334455667788" },
              { role: "other", method: "GET", url: "https://api.example.org/orders/1", status: 403, bytes: 19, sha256: "8877665544332211" },
            ],
            results: [
              {
                scenario: "access",
                status: "clear",
                detail: "Доступ ограничен (403)",
                diagnostics: {
                  method: "GET",
                  path: "/orders/1",
                  status: 403,
                  content_type: "application/json",
                  bytes: 19,
                  duration_ms: 8,
                  owasp_api: "API1:2023",
                  cwe: "CWE-639",
                  baseline_vs_probe: {
                    baseline_status: 200,
                    baseline_bytes: 77,
                    probe_status: 403,
                    probe_bytes: 19,
                    added_keys: [],
                    removed_keys: ["total"],
                    changed_keys: [],
                  },
                },
              },
            ],
            findings: [],
          }),
          { status: 200 }
        );
      }
      // API run
      return new Response(
        JSON.stringify({
          requests: 2,
          method: "GET",
          spec_summary: { format: "openapi3", spec_version: "3.0.0", title: "Inventory API", api_version: "1.0", endpoint_count: 3 },
          results: [
            {
              scenario: "openapi_inventory",
              status: "finding",
              detail: "Найдены недокументированные поля",
              diagnostics: {
                method: "GET",
                path: "/openapi.json",
                status: 200,
                content_type: "application/json",
                bytes: 512,
                duration_ms: 15,
                owasp_api: "API9:2023",
                cwe: "CWE-1059",
              },
            },
          ],
          findings: [
            {
              rule: "api.openapi-drift",
              severity: "low",
              title: "OpenAPI drift",
              evidence: "GET /openapi.json",
              recommendation: "Update spec",
              owasp_api: "API9:2023",
              cwe: "CWE-1059",
            },
          ],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 10));

    domEnv.byId.get("assessment-asset-name").value = "https://api.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // Submit access comparison form
    domEnv.byId.get("assessment-access-url").value = "https://api.example.org/orders/1";
    domEnv.byId.get("assessment-access-owner-auth").value = "Bearer tok1";
    domEnv.byId.get("assessment-access-other-auth").value = "Bearer tok2";
    domEnv.byId.get("assessment-access-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    const accessResultsText = domEnv.byId.get("assessment-access-results").textContent;
    assert.match(accessResultsText, /Доступ ограничен \(403\)/);
    assert.match(accessResultsText, /API1:2023/);
    assert.match(accessResultsText, /CWE-639/);
    assert.match(accessResultsText, /112233445566/);
    assert.match(accessResultsText, /total/);

    // Submit API form
    domEnv.byId.get("assessment-api-url").value = "https://api.example.org/items";
    for (const cb of domEnv.byId.get("assessment-api-form").querySelectorAll('input[name="api-check"]')) {
      cb.checked = cb.value === "openapi_inventory";
    }
    domEnv.byId.get("assessment-api-form").requestSubmit();
    await new Promise((r) => setTimeout(r, 10));

    const apiResultsText = domEnv.byId.get("assessment-api-results").textContent;
    assert.match(apiResultsText, /Найдены недокументированные поля/);
    assert.match(apiResultsText, /Inventory API v1\.0 · endpoints: 3/);
    assert.match(apiResultsText, /API9:2023/);
    assert.match(apiResultsText, /CWE-1059/);

    // JSON export/import round-trip preserves everything via checkedReport
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    const reimported = checkedReport(JSON.parse(JSON.stringify(saved.report)));
    assert.equal(reimported.checks.length, 2);
    assert.equal(reimported.checks[0].comparison[0].sha256, "1122334455667788");
    assert.deepEqual(reimported.checks[0].outcomes[0].diagnostics.baseline_vs_probe.removed_keys, ["total"]);
    assert.equal(reimported.checks[1].spec_summary.title, "Inventory API");
    assert.equal(reimported.findings[0].owasp_api, "API9:2023");
    assert.equal(reimported.findings[0].cwe, "CWE-1059");

    // SARIF round-trip preserves OWASP/CWE tags
    const sarifRoundTrip = sarifFindings(toSarif(reimported));
    assert.equal(sarifRoundTrip[0].owasp_api, "API9:2023");
    assert.equal(sarifRoundTrip[0].cwe, "CWE-1059");
  });

  it("handles non-array HTMLCollection in prepareRetestForm, valid HTML5 delay step, disallowed headers, secret query params, and prototype safety", () => {
    // 1. HTMLCollection / HTMLOptionsCollection (Array.isArray === false) in prepareRetestForm
    const urlEl = { value: "", checkValidity: () => true };
    const parameterEl = { value: "" };
    let dispatchedChange = 0;
    const optionItems = [
      { value: "GET:query" },
      { value: "POST:form" },
      { value: "POST:json" },
      { value: "PUT:form" },
    ];
    const htmlCollectionLike = {
      length: optionItems.length,
      0: optionItems[0],
      1: optionItems[1],
      2: optionItems[2],
      3: optionItems[3],
    };
    assert.equal(Array.isArray(htmlCollectionLike), false);
    const methodEl = {
      value: "GET:query",
      children: htmlCollectionLike,
      dispatchEvent(ev) {
        if (ev?.type === "change") dispatchedChange += 1;
      },
    };
    const formEl = {
      querySelectorAll: () => [{ value: "reflection", checked: false, disabled: false }],
    };
    const prep = prepareRetestForm({
      finding: {
        source: "active",
        rule: "active.reflection",
        target_url: "https://staging.example.org/search",
        method: "POST",
        parameter: "q",
        parameter_location: "json",
      },
      urlEl,
      methodEl,
      parameterEl,
      formEl,
    });
    assert.equal(prep.ok, true);
    assert.equal(methodEl.value, "POST:json");
    assert.equal(parameterEl.value, "q");
    assert.equal(dispatchedChange, 1);

    // Also verify .options collection preference over .children when both are array-like
    const methodWithOptions = {
      value: "GET:query",
      options: {
        length: 2,
        0: { value: "GET:query" },
        1: { value: "PUT:form" },
        [Symbol.iterator]: function* () {
          yield this[0];
          yield this[1];
        },
      },
      children: { length: 0 },
      dispatchEvent() {},
    };
    const prepPut = prepareRetestForm({
      finding: {
        source: "active",
        rule: "active.sql-error",
        target_url: "https://staging.example.org/items",
        method: "PUT",
        parameter: "name",
        parameter_location: "form",
      },
      urlEl: { value: "", checkValidity: () => true },
      methodEl: methodWithOptions,
      parameterEl: { value: "" },
      formEl: { querySelectorAll: () => [{ value: "sql_error", checked: false, disabled: false }] },
    });
    assert.equal(prepPut.ok, true);
    assert.equal(methodWithOptions.value, "PUT:form");

    // 2. HTML5 delay step validation in web/assessment.html matches default value=250
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const assessmentHtml = fs.readFileSync(path.join(repoRoot, "web", "assessment.html"), "utf8");
    for (const delayId of ["assessment-active-delay", "assessment-access-delay", "assessment-api-delay"]) {
      const m = assessmentHtml.match(new RegExp(`<input[^>]*id="${delayId}"[^>]*>`));
      assert.ok(m, `Missing #${delayId}`);
      const minAttr = Number(m[0].match(/min="(\d+)"/)?.[1]);
      const maxAttr = Number(m[0].match(/max="(\d+)"/)?.[1]);
      const stepAttr = Number(m[0].match(/step="(\d+)"/)?.[1]);
      const valAttr = Number(m[0].match(/value="(\d+)"/)?.[1]);
      assert.equal(valAttr, 250);
      assert.equal((valAttr - minAttr) % stepAttr, 0);
      assert.equal(parseQueueDelayMs(String(valAttr)), 250);
      assert.ok(valAttr >= minAttr && valAttr <= maxAttr);
    }

    // 3. Disallowed custom headers parity (all 27 server-blocked headers)
    assert.equal(DISALLOWED_CUSTOM_HEADERS.size, 27);
    for (const hdr of [
      "Authorization",
      "Cookie",
      "Set-Cookie",
      "Content-Type",
      "Host",
      "X-Forwarded-Host",
      "X-Forwarded-For",
      "X-Forwarded-Proto",
      "Forwarded",
      "X-HTTP-Method-Override",
      "X-Method-Override",
      "X-Original-Url",
      "X-Rewrite-Url",
      "Proxy-Authorization",
    ]) {
      assert.throws(() => parseCustomHeadersInput(`${hdr}: bad-value`), /запрещён/);
      assert.throws(() => parseCustomHeadersInput({ [hdr]: "bad-value" }), /запрещён/);
    }

    // 4. Prototype keys rejected in parseCustomHeadersInput and applyAssessmentCatalog
    for (const badPayload of [
      '{"__proto__":"evil"}',
      '{"constructor":"evil"}',
      '{"prototype":"evil"}',
      "constructor: evil",
      "prototype: evil",
    ]) {
      assert.throws(() => parseCustomHeadersInput(badPayload));
    }
    assert.equal(({}).evil, undefined);

    const prevApiLen = API_CHECKS.length;
    applyAssessmentCatalog({
      http: { scenarios: ["__proto__", "constructor", "prototype"] },
      api: {
        checks: ["__proto__", "constructor"],
        labels: { __proto__: "bad", constructor: "bad" },
        rules: {
          rate_limit: ["__proto__", "constructor", "prototype"],
          __proto__: ["api.evil"],
        },
      },
      labels: { __proto__: "bad", constructor: "bad" },
      retest_rules: { __proto__: "headers", constructor: "headers", prototype: "headers" },
    });
    assert.equal(API_CHECKS.length, prevApiLen);
    assert.equal(Object.hasOwn(ACTIVE_SCENARIOS, "__proto__"), false);
    assert.equal(Object.hasOwn(ACTIVE_SCENARIOS, "constructor"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "__proto__"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "constructor"), false);
    assert.equal(Object.hasOwn(RETEST_SCENARIOS, "prototype"), false);

    // 5. SECRET_QUERY_KEY_RE redacts hyphenated & short session params without over-redacting benign params
    const maskedUrl = sanitizeNonSecretUrl(
      "https://api.example.org/items?api-key=k1&x-api-key=k2&access-token=t1&auth-token=t2&client-secret=s1&session-id=sid1&sid=s2&jsessionid=j1&page=3&user_id=9"
    );
    assert.match(maskedUrl, /api-key=%5BREDACTED%5D/);
    assert.match(maskedUrl, /x-api-key=%5BREDACTED%5D/);
    assert.match(maskedUrl, /access-token=%5BREDACTED%5D/);
    assert.match(maskedUrl, /auth-token=%5BREDACTED%5D/);
    assert.match(maskedUrl, /client-secret=%5BREDACTED%5D/);
    assert.match(maskedUrl, /session-id=%5BREDACTED%5D/);
    assert.match(maskedUrl, /sid=%5BREDACTED%5D/);
    assert.match(maskedUrl, /jsessionid=%5BREDACTED%5D/);
    assert.match(maskedUrl, /page=3/);
    assert.match(maskedUrl, /user_id=9/);
    assert.equal(
      sanitizeNonSecretPath("/callback?x-api-key=secret123&sid=abc&view=full"),
      "/callback?x-api-key=%5BREDACTED%5D&sid=%5BREDACTED%5D&view=full"
    );
  });

  it("P1 single-run cancel buttons abort fetch and wait for cancelAssessment before unlocking, and cancelAssessment/parseOpenApiSpecRequest retry stale CSRF on 403", async () => {
    initAuthToken();
    // Seed cached CSRF token so cancelAssessment hits a stale-CSRF 403 on first POST
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ csrf_token: "csrf-stale-0" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    await apiGet("/api/state");

    // 1. Stale CSRF 403 retry in cancelAssessment and parseOpenApiSpecRequest
    let cancelAttempts = 0;
    let stateRefreshes = 0;
    const cancelRes = await cancelAssessment({
      fetchImpl: async (url, init = {}) => {
        if (url === "/api/state") {
          stateRefreshes += 1;
          return new Response(JSON.stringify({ csrf_token: `csrf-refreshed-${stateRefreshes}` }), { status: 200 });
        }
        cancelAttempts += 1;
        if (cancelAttempts === 1) {
          assert.equal(init.headers["X-Qwen-CSRF"], "csrf-stale-0");
          return new Response(JSON.stringify({ error: "Invalid CSRF" }), { status: 403 });
        }
        assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-1");
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      },
    });
    assert.deepEqual(cancelRes, { ok: true, cancelling: true });
    assert.equal(cancelAttempts, 2);

    let parseAttempts = 0;
    const parsedSpec = await parseOpenApiSpecRequest(
      { spec_text: '{"openapi":"3.0.1"}' },
      {
        fetchImpl: async (url, init = {}) => {
          if (url === "/api/state") {
            stateRefreshes += 1;
            return new Response(JSON.stringify({ csrf_token: `csrf-refreshed-${stateRefreshes}` }), { status: 200 });
          }
          parseAttempts += 1;
          if (parseAttempts === 1) {
            assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-1");
            return new Response(JSON.stringify({ error: "Stale CSRF" }), { status: 403 });
          }
          assert.equal(init.headers["X-Qwen-CSRF"], "csrf-refreshed-2");
          return new Response(JSON.stringify({ ok: true, endpoints: [], spec_summary: {} }), { status: 200 });
        },
      }
    );
    assert.equal(parsedSpec.ok, true);
    assert.equal(parseAttempts, 2);

    // 2. Single-run cancel buttons (active, access, api) and queue cancel wait for /api/assessment/cancel
    let activeRunSignal = null;
    let releaseCancelGate = null;
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-single-cancel" }), { status: 200 });
      }
      if (url === "/api/events") {
        return new Response("", { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/cancel") {
        await new Promise((resolve) => {
          releaseCancelGate = resolve;
        });
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      if (url === "/api/assessment/run") {
        activeRunSignal = init.signal || null;
        return await new Promise((_, reject) => {
          if (activeRunSignal) {
            if (activeRunSignal.aborted) {
              reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
              return;
            }
            activeRunSignal.addEventListener("abort", () => {
              reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
            });
          }
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await new Promise((r) => setTimeout(r, 10));
    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    // 2a. Active single-run cancel
    const activeSubmitBtn = domEnv.byId.get("assessment-active-form").querySelector('button[type="submit"]');
    const accessSubmitBtn = domEnv.byId.get("assessment-access-form").querySelector('button[type="submit"]');
    const apiSubmitBtn = domEnv.byId.get("assessment-api-form").querySelector('button[type="submit"]');
    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/search";
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 10));
    const activeCancelBtn = domEnv.byId.get("assessment-active-cancel");
    assert.equal(activeCancelBtn.disabled, false);
    assert.equal(activeSubmitBtn.disabled, true);
    activeCancelBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(activeCancelBtn.disabled, true);
    assert.equal(activeSubmitBtn.disabled, true);
    releaseCancelGate();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(activeSubmitBtn.disabled, false);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /отмен/i);

    // 2b. Access single-run cancel
    releaseCancelGate = null;
    domEnv.byId.get("assessment-access-url").value = "https://staging.example.org/orders/1";
    domEnv.byId.get("assessment-access-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 10));
    const accessCancelBtn = domEnv.byId.get("assessment-access-cancel");
    assert.equal(accessCancelBtn.disabled, false);
    assert.equal(accessSubmitBtn.disabled, true);
    accessCancelBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(accessSubmitBtn.disabled, true);
    releaseCancelGate();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(accessSubmitBtn.disabled, false);

    // 2c. API single-run cancel
    releaseCancelGate = null;
    domEnv.byId.get("assessment-api-url").value = "https://staging.example.org/api/users";
    const apiBox = domEnv.byId.get("assessment-api-checks-box");
    const firstApiCb = apiBox.querySelector('input[type="checkbox"]');
    firstApiCb.checked = true;
    domEnv.byId.get("assessment-api-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 10));
    const apiCancelBtn = domEnv.byId.get("assessment-api-cancel");
    assert.equal(apiCancelBtn.disabled, false);
    assert.equal(apiSubmitBtn.disabled, true);
    apiCancelBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(activeRunSignal?.aborted, true);
    assert.equal(apiSubmitBtn.disabled, true);
    releaseCancelGate();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(apiSubmitBtn.disabled, false);

    // 2d. Queue cancel awaits cancelAssessment() before clearing busy state
    releaseCancelGate = null;
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/q1\nhttps://staging.example.org/q2";
    domEnv.byId.get("assessment-active-start-queue").click();
    await new Promise((r) => setTimeout(r, 10));
    const qCancelBtn = domEnv.byId.get("assessment-active-cancel-queue");
    assert.equal(qCancelBtn.disabled, false);
    qCancelBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(domEnv.byId.get("assessment-active-start-queue").disabled, true);
    releaseCancelGate();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(domEnv.byId.get("assessment-active-start-queue").disabled, false);
  });

  it("P1 strips secrets from raw requests/headers, enforces MAX_CHECKS/finding limits & verified guard, and rejects SARIF import if asset is deleted mid-read", async () => {
    const cleanedRaw = stripSecretsFromRawRequest(
      "POST /api/users HTTP/1.1\nHost: api.example.org\nAuthorization: Bearer top-secret\nCookie: sid=abc\nX-Api-Key: secret-key\nContent-Type: application/json\n\n{\"name\":\"alice\"}"
    );
    assert.equal(cleanedRaw.includes("top-secret"), false);
    assert.equal(cleanedRaw.includes("sid=abc"), false);
    assert.equal(cleanedRaw.includes("secret-key"), false);
    assert.match(cleanedRaw, /^POST \/api\/users HTTP\/1\.1/);
    assert.match(cleanedRaw, /Content-Type: application\/json/);
    assert.match(cleanedRaw, /\{"name":"alice"\}/);

    const cleanedHeaders = stripSecretsFromCustomHeaders(
      "Authorization: Bearer abc\nCookie: c=1\nProxy-Authorization: Basic xyz\nX-CSRF-Custom: csrf-1\nX-XSRF: xsrf-1\nX-Credential: cred-1\nX-Passphrase: p1\nAccept: application/json\nX-Custom-Trace: trace-1"
    );
    assert.equal(cleanedHeaders.includes("Bearer abc"), false);
    assert.equal(cleanedHeaders.includes("Cookie:"), false);
    assert.equal(cleanedHeaders.includes("Proxy-Authorization:"), false);
    assert.equal(cleanedHeaders.includes("csrf-1"), false);
    assert.equal(cleanedHeaders.includes("xsrf-1"), false);
    assert.equal(cleanedHeaders.includes("cred-1"), false);
    assert.equal(cleanedHeaders.includes("p1"), false);
    assert.equal(cleanedHeaders, "Accept: application/json\nX-Custom-Trace: trace-1");

    // Pre-seed MAX_CHECKS - 1 entries + open finding so next check tests MAX_CHECKS cap and empty outcomes guard
    const seededChecks = Array.from({ length: MAX_CHECKS - 1 }, (_, idx) => ({
      assetId: "a1",
      kind: "active",
      at: `2026-12-06T12:${String(idx % 60).padStart(2, "0")}:00.000Z`,
      count: 0,
      summary: `old-${idx}`,
      outcomes: [{ scenario: "headers", status: "clear", detail: "ok" }],
    }));
    const seededReport = {
      version: 1,
      assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
      findings: [
        {
          id: "f-open-1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "Missing CSP",
          evidence: "GET /app",
          recommendation: "Add CSP",
          target_url: "https://staging.example.org/app",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: seededChecks,
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));

    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-sec" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/run") {
        return new Response(
          JSON.stringify({
            ok: true,
            requests: 1,
            results: [],
            findings: [
              {
                rule: "active.oversized",
                severity: "low",
                title: "T".repeat(250),
                evidence: "E".repeat(1600),
                recommendation: "R".repeat(950),
                target_url: "https://staging.example.org/app?token=leak-url",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await new Promise((r) => setTimeout(r, 10));

    // Populate raw & custom header fields and enable auto-clear after 200 response
    domEnv.byId.get("assessment-active-raw").value =
      "GET /app HTTP/1.1\nAuthorization: Bearer raw-secret\nAccept: text/html";
    domEnv.byId.get("assessment-access-raw").value =
      "GET /orders/1 HTTP/1.1\nCookie: sid=access-secret\nAccept: application/json";
    domEnv.byId.get("assessment-api-raw").value =
      "POST /api HTTP/1.1\nX-Api-Key: api-secret\nContent-Type: application/json";
    domEnv.byId.get("assessment-api-headers").value =
      "X-Auth-Token: leak\nX-Client-Version: 2.1";
    domEnv.byId.get("assessment-auto-clear-secrets").checked = true;

    domEnv.byId.get("assessment-active-url").value = "https://staging.example.org/app";
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 20));

    // Active HTTP 200 auto-clear sanitized active-raw; #assessment-clear-secrets sanitizes access/api raw & api-headers too
    assert.equal(domEnv.byId.get("assessment-active-raw").value.includes("raw-secret"), false);
    assert.match(domEnv.byId.get("assessment-active-raw").value, /Accept: text\/html/);
    domEnv.byId.get("assessment-clear-secrets").click();
    assert.equal(domEnv.byId.get("assessment-access-raw").value.includes("access-secret"), false);
    assert.equal(domEnv.byId.get("assessment-api-raw").value.includes("api-secret"), false);
    assert.equal(domEnv.byId.get("assessment-api-headers").value, "X-Client-Version: 2.1");

    const afterRun = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    // Checks reach MAX_CHECKS, and submitting another active check enforces the MAX_CHECKS limit
    assert.equal(afterRun.report.checks.length, MAX_CHECKS);
    domEnv.byId.get("assessment-active-form").dispatchEvent({ type: "submit" });
    await new Promise((r) => setTimeout(r, 10));
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Отчёт вмещает до 300 проверок/);
    // Open finding did NOT flip to verified when results/outcomes was empty
    const openFinding = afterRun.report.findings.find((f) => f.id === "f-open-1");
    assert.equal(openFinding.status, "open");
    // New finding fields clamped & secret query redacted
    const clampedFinding = afterRun.report.findings.find((f) => f.rule === "active.oversized");
    assert.ok(clampedFinding.title.length <= 180);
    assert.ok(clampedFinding.evidence.length <= 1400);
    assert.ok(clampedFinding.recommendation.length <= 800);
    assert.equal(clampedFinding.target_url.includes("leak-url"), false);

    // Delete asset mid-SARIF file read -> import must abort without adding orphaned findings
    let releaseSarifRead;
    const sarifGate = new Promise((resolve) => {
      releaseSarifRead = resolve;
    });
    const sarifInput = domEnv.byId.get("assessment-sarif-file");
    sarifInput.files = [
      {
        name: "late.sarif",
        size: 120,
        text: () => sarifGate,
      },
    ];
    const prevCount = afterRun.report.findings.length;
    sarifInput.dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 5));
    domEnv.byId.get("assessment-delete-asset").click();
    releaseSarifRead(
      JSON.stringify({
        version: "2.1.0",
        runs: [{ results: [{ ruleId: "xss", level: "error", message: { text: "XSS\ndetail" } }] }],
      })
    );
    await new Promise((r) => setTimeout(r, 15));
    const afterDeletedImport = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(afterDeletedImport.report.assets.length, 0);
    assert.equal(afterDeletedImport.report.findings.length, 0);
    assert.equal(afterDeletedImport.report.findings.some((f) => f.rule === "xss"), false);
    assert.ok(domEnv.byId.get("assessment-import-message").textContent.length > 0);
  });

  it("P1 OpenAPI URL mode enforces mutual exclusion, disables parse in-flight, keeps base paths & {id} templates, handles dict sample_query & form sample_body", async () => {
    const sanitizedSpec = sanitizeSpecSummary({
      title: "Orders",
      version: "1.0",
      server_urls: ["/v2", "/internal?api_key=leak", "javascript:alert(1)"],
      endpoints: [],
    });
    assert.deepEqual(sanitizedSpec.server_urls, ["/v2", "/internal?api_key=%5BREDACTED%5D"]);

    let releaseParse;
    const parseCalls = [];
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-openapi-p1" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === "/api/assessment/openapi-parse") {
        parseCalls.push(JSON.parse(init.body));
        await new Promise((resolve) => {
          releaseParse = resolve;
        });
        return new Response(
          JSON.stringify({
            ok: true,
            spec_summary: {
              title: "Users API",
              version: "2.0",
              server_urls: ["/v2"],
            },
            endpoints: [
              {
                method: "POST",
                path: "/users/{id}/profile",
                url: "/users/{id}/profile",
                summary: "Update user profile",
                sample_query: { expand: "roles", limit: "20" },
                request_content_type: "application/x-www-form-urlencoded",
                sample_body: "name=alice&role=user",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 200 });
    };

    initAssessmentPage({ initAuth: true, enableLiveSync: false });
    await new Promise((r) => setTimeout(r, 10));

    const specTextarea = domEnv.byId.get("assessment-openapi-spec");
    const specUrlInput = domEnv.byId.get("assessment-openapi-url");
    const parseBtn = domEnv.byId.get("assessment-openapi-parse");
    specTextarea.value = '{"openapi":"3.0.1"}';
    specUrlInput.value = "https://staging.example.org/openapi.json";
    parseBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    // Mutual exclusion blocks sending both spec_text and spec_url
    assert.equal(parseCalls.length, 0);
    assert.ok(domEnv.byId.get("assessment-openapi-message").textContent.length > 0);

    // Selecting a file clears spec_url
    const specFileInput = domEnv.byId.get("assessment-openapi-file");
    specFileInput.files = [{ name: "api.json", size: 20, text: async () => '{"openapi":"3.0.1"}' }];
    specFileInput.dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(specUrlInput.value, "");

    // Use URL mode with base URL path + disabled button guard while request is in flight
    specTextarea.value = "";
    specUrlInput.value = "https://staging.example.org/openapi.json";
    domEnv.byId.get("assessment-openapi-base-url").value = "https://staging.example.org/v2";
    parseBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(parseBtn.disabled, true);
    assert.equal(parseCalls.length, 1);
    assert.equal(parseCalls[0].spec_url, "https://staging.example.org/openapi.json");
    assert.equal(Object.hasOwn(parseCalls[0], "spec_text"), false);
    releaseParse();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(parseBtn.disabled, false);

    // Form-encoded sample_body routes to api-raw (keeping api-json-body empty), base path & {id} template preserved, hints shown
    domEnv.byId.get("assessment-openapi-fill-api").click();
    assert.match(domEnv.byId.get("assessment-api-url").value, /^https:\/\/staging\.example\.org\/v2\/users\/(\{id\}|%7Bid%7D)\/profile/);
    assert.match(domEnv.byId.get("assessment-openapi-message").textContent, /\{id\}/);
    assert.equal(domEnv.byId.get("assessment-api-json-body").value, "");
    assert.match(domEnv.byId.get("assessment-api-raw").value, /Content-Type: application\/x-www-form-urlencoded/);
    assert.match(domEnv.byId.get("assessment-api-raw").value, /name=alice&role=user/);

    // Dict sample_query fills query string on active-url and form sample_body fills active-body
    domEnv.byId.get("assessment-openapi-fill-active").click();
    const filledActiveUrl = domEnv.byId.get("assessment-active-url").value;
    assert.match(filledActiveUrl, /expand=roles&limit=20/);
    assert.equal(domEnv.byId.get("assessment-active-body").value, "name=alice&role=user");
  });

  it("P1 handles SSE heartbeat/watchdog, bfcache pageshow/visibility recovery, teardown cleanup, cancelled chat skip, start dedup, and ui remote sync banner", async () => {
    const timers = [];
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    let fakeTimerId = 10000;
    const clearedIds = new Set();
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 1000) {
        const id = ++fakeTimerId;
        timers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id > 10000) {
        clearedIds.add(id);
        return;
      }
      origClearTimeout(id);
    };

    try {
      let sseConnections = 0;
      let stateCalls = 0;
      let sseControllers = [];
      globalThis.fetch = async (url) => {
        if (url === "/api/state") {
          stateCalls += 1;
          return new Response(JSON.stringify({ csrf_token: `csrf-live-${stateCalls}`, state_seq: stateCalls }), {
            status: 200,
          });
        }
        if (url === "/api/assessment/catalog" || url === "/api/scope") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (url === "/api/events") {
          sseConnections += 1;
          const encoder = new TextEncoder();
          const stream = new ReadableStream({
            start(controller) {
              sseControllers.push(controller);
              const started = {
                state_seq: 1,
                run_id: "chat-dedup-1",
                source: "chat",
                mode: "api",
                url: "https://staging.example.org/api/orders?api_key=leak-sse",
                status: "running",
              };
              const cancelled = {
                state_seq: 2,
                run_id: "chat-cancelled-1",
                source: "chat",
                mode: "api",
                url: "https://staging.example.org/api/orders",
                status: "cancelled",
                cancelled: true,
                results: [{ scenario: "jwt_none", status: "clear", detail: "HTTP 401" }],
                findings: [],
                requests: 1,
              };
              const remoteUi = {
                state_seq: 3,
                run_id: "ui-remote-1",
                source: "ui",
                mode: "active",
                url: "https://staging.example.org/home",
                status: "completed",
                results: [{ scenario: "headers", status: "clear", detail: "ok" }],
                findings: [],
                requests: 1,
              };
              controller.enqueue(
                encoder.encode(
                  `event: heartbeat\ndata: {}\n\n` +
                    `event: assessment_started\ndata: ${JSON.stringify(started)}\n\n` +
                    `event: assessment_started\ndata: ${JSON.stringify(started)}\n\n` +
                    `event: assessment_finished\ndata: ${JSON.stringify(cancelled)}\n\n` +
                    `event: assessment_finished\ndata: ${JSON.stringify(remoteUi)}\n\n` +
                    `event: resync\ndata: {}\n\n`
                )
              );
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          });
        }
        return new Response("{}", { status: 200 });
      };

      initAssessmentPage({ initAuth: true, enableLiveSync: true });
      await new Promise((r) => origSetTimeout(r, 25));

      assert.ok(sseConnections >= 1);
      // Cancelled chat run not persisted; remote UI run didn't add a duplicate check
      const savedRaw = domEnv.sessionStore.getItem("qwen-ui-assessment-v1");
      const saved = savedRaw ? JSON.parse(savedRaw) : null;
      assert.equal(saved?.report?.checks?.length || 0, 0);
      assert.match(domEnv.byId.get("assessment-sync-message").textContent, /соседней вкладки|другой вкладке|активной/i);
      assert.equal(domEnv.byId.get("assessment-sync-message").textContent.includes("leak-sse"), false);

      // Fire an un-cleared heartbeat/connect watchdog timer -> triggers reconnect
      const activeTimer = timers.find((t) => !clearedIds.has(t.id) && t.delay >= 5000);
      assert.ok(activeTimer);
      const prevConns = sseConnections;
      activeTimer.fn();
      await new Promise((r) => origSetTimeout(r, 15));
      assert.ok(sseConnections >= prevConns);

      // visibilitychange & bfcache pageshow trigger recovery
      const beforeRecoveryConns = sseConnections;
      const beforeRecoveryStates = stateCalls;
      domEnv.doc.hidden = false;
      Object.defineProperty(domEnv.doc, "visibilityState", {
        configurable: true,
        writable: true,
        value: "visible",
      });
      domEnv.doc.dispatchEvent({ type: "visibilitychange" });
      domEnv.win.dispatchEvent({ type: "pageshow", persisted: true });
      await new Promise((r) => origSetTimeout(r, 15));
      assert.ok(sseConnections > beforeRecoveryConns || stateCalls > beforeRecoveryStates);

      // Teardown removes listeners so subsequent pageshow/visibilitychange do nothing
      teardownAssessmentPageForTest();
      const postTeardownConns = sseConnections;
      const postTeardownStates = stateCalls;
      domEnv.doc.dispatchEvent({ type: "visibilitychange" });
      domEnv.win.dispatchEvent({ type: "pageshow", persisted: true });
      await new Promise((r) => origSetTimeout(r, 15));
      assert.equal(sseConnections, postTeardownConns);
      assert.equal(stateCalls, postTeardownStates);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });

  it("P2 enforces parseArguments object guard, catalog label sync, WCAG focus preservation, stable live regions, duplicate manual no-save, assetSwitch vs open-report, and safe render fallbacks", async () => {
    // 1. parseArguments rejects JSON arrays
    assert.deepEqual(parseArguments("[1, 2, 3]"), { raw: "[1, 2, 3]" });
    assert.deepEqual(parseArguments('{"url":"https://example.org"}'), { url: "https://example.org" });

    // 2. Wrap an existing api-check in <label> to verify catalog sync updates existing labels cleanly
    const apiChecksBox = domEnv.byId.get("assessment-api-checks-box");
    const existingOpenApiCb = [...apiChecksBox.querySelectorAll('input[name="api-check"]')].find(
      (n) => n.value === "openapi_inventory"
    );
    const labelWrap = domEnv.doc.createElement("label");
    existingOpenApiCb.replaceWith(labelWrap);
    labelWrap.append(existingOpenApiCb, " Устаревшая подпись");
    existingOpenApiCb.checked = true;

    // 2b. Verify renderAssessmentReportView handles missing CHECKS/SEVERITIES/SOURCES and invalid dates cleanly
    const elLookup = (name) => domEnv.doc.getElementById(`assessment-${name}`);
    renderAssessmentReportView({
      el: elLookup,
      dateFormat: new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" }),
      report: {
        version: 1,
        assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
        findings: [
          {
            id: "f-unknown-1",
            assetId: "a1",
            source: "unknown-src",
            rule: "custom.rule.1",
            severity: "custom-sev",
            title: "Fallback finding",
            evidence: "ev",
            recommendation: "",
            status: "open",
            updatedAt: "2026-12-06T12:00:00.000Z",
          },
        ],
        checks: [
          {
            assetId: "a1",
            kind: "unknown-kind",
            at: "not-a-valid-date",
            count: 1,
            summary: "unknown check summary",
          },
        ],
      },
      assetId: "a1",
      filters: { severity: "all", owasp: "all", source: "all", status: "all" },
      hasReportData: true,
      assessmentBusy: false,
      callbacks: {},
    });
    assert.equal(domEnv.byId.get("assessment-findings").textContent.includes("undefined"), false);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /custom-sev · unknown-src/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /unknown-kind/);
    assert.match(domEnv.byId.get("assessment-history").textContent, /not-a-valid-date/);

    // Pre-seed valid saved report so UI interactive checks exercise catalog sync, manual finding dedup/tags, focus & assetSwitch
    const seededReport = {
      version: 1,
      assets: [
        { id: "a1", name: "https://staging.example.org", scope: "" },
        { id: "a2", name: "https://second.example.org", scope: "" },
      ],
      findings: [
        {
          id: "f-edge-1",
          assetId: "a1",
          source: "active",
          rule: "active.csp",
          severity: "medium",
          title: "First finding",
          evidence: "ev 1",
          recommendation: "",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
        {
          id: "f-edge-2",
          assetId: "a1",
          source: "manual",
          rule: "MANUAL",
          severity: "low",
          title: "Second finding",
          evidence: "ev 2",
          recommendation: "",
          status: "open",
          updatedAt: "2026-12-06T12:00:00.000Z",
        },
      ],
      checks: [
        {
          assetId: "a1",
          kind: "http",
          at: "2026-12-06T12:00:00.000Z",
          count: 1,
          summary: "ok",
        },
      ],
    };
    domEnv.sessionStore.setItem("qwen-ui-assessment-v1", JSON.stringify({ report: seededReport, assetId: "a1" }));

    let releaseRunGate;
    globalThis.fetch = async (url) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-p2-ux" }), { status: 200 });
      }
      if (url === "/api/assessment/catalog") {
        return new Response(
          JSON.stringify({
            api: {
              checks: ["openapi_inventory", "new_p2_probe"],
              labels: {
                openapi_inventory: "OpenAPI инвентаризация и схема",
                new_p2_probe: "Новая проба каталога",
              },
            },
          }),
          { status: 200 }
        );
      }
      if (url === "/api/assessment/run") {
        return await new Promise((resolve) => {
          releaseRunGate = () => resolve(new Response(JSON.stringify({ ok: true, requests: 0, results: [], findings: [] }), { status: 200 }));
        });
      }
      if (url === "/api/assessment/cancel") {
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const page = initAssessmentPage({ initAuth: true, enableLiveSync: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 15));

    // Existing checkbox label synced from catalog while keeping .checked state
    assert.match(labelWrap.textContent, /OpenAPI инвентаризация и схема/);
    assert.equal(existingOpenApiCb.checked, true);

    // 3. Stable aria-live / role semantics on message(): error keeps role="status" (never flips to alert)
    const manualMsg = domEnv.byId.get("assessment-manual-message");
    manualMsg.setAttribute("role", "status");
    domEnv.byId.get("assessment-finding-title").value = "";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.equal(manualMsg.dataset.error, "true");
    assert.equal(manualMsg.getAttribute("role"), "status");

    // 4. Duplicate manual finding skips save(), while new finding saves OWASP + CWE
    const rawBeforeDup = domEnv.sessionStore.getItem("qwen-ui-assessment-v1");
    domEnv.byId.get("assessment-finding-title").value = "Second finding";
    domEnv.byId.get("assessment-finding-severity").value = "low";
    domEnv.byId.get("assessment-finding-evidence").value = "ev 2";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.match(manualMsg.textContent, /уже есть/i);
    assert.equal(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"), rawBeforeDup);

    domEnv.byId.get("assessment-finding-title").value = "Manual tagged finding";
    domEnv.byId.get("assessment-finding-severity").value = "high";
    domEnv.byId.get("assessment-finding-owasp").value = "API1:2023";
    domEnv.byId.get("assessment-finding-cwe").value = "CWE-639";
    domEnv.byId.get("assessment-finding-evidence").value = "GET /api/orders/2 returned owner data";
    domEnv.byId.get("assessment-finding-form").dispatchEvent({ type: "submit" });
    assert.match(manualMsg.textContent, /Находка сохранена/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /API1:2023/);
    assert.match(domEnv.byId.get("assessment-findings").textContent, /CWE-639/);

    // 5. Deleting a finding while focused preserves focus on remaining finding button or empty fallback
    const findingsList = domEnv.byId.get("assessment-findings");
    const firstDeleteBtn = findingsList.children[0].querySelector(".assessment-finding-delete");
    firstDeleteBtn.focus();
    assert.equal(domEnv.doc.activeElement, firstDeleteBtn);
    firstDeleteBtn.click();
    assert.ok(findingsList.contains(domEnv.doc.activeElement));

    // Delete remaining findings -> focus moves to empty fallback element
    while (findingsList.children.length > 0) {
      const btn = findingsList.children[0].querySelector(".assessment-finding-delete");
      btn.focus();
      btn.click();
    }
    assert.equal(domEnv.doc.activeElement, domEnv.byId.get("assessment-findings-empty"));

    // 6. Pause -> Resume -> Cancel focus preservation
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/q1\nhttps://staging.example.org/q2";
    const startQ = domEnv.byId.get("assessment-active-start-queue");
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelQBtn = domEnv.byId.get("assessment-active-cancel-queue");
    startQ.click();
    await new Promise((r) => setTimeout(r, 10));
    pauseBtn.focus();
    pauseBtn.click();
    assert.equal(domEnv.doc.activeElement, resumeBtn);
    resumeBtn.click();
    assert.equal(domEnv.doc.activeElement, pauseBtn);
    cancelQBtn.focus();
    cancelQBtn.click();
    assert.equal(domEnv.doc.activeElement, domEnv.byId.get("assessment-active-message"));
    releaseRunGate();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(domEnv.doc.activeElement, startQ);

    // 7. Switching assetSelect mid open-report read must NOT abort open-report
    let resolveReportFile;
    const reportGate = new Promise((resolve) => {
      resolveReportFile = resolve;
    });
    const reportFileInput = domEnv.byId.get("assessment-report-file");
    reportFileInput.files = [
      {
        name: "imported.json",
        size: 160,
        text: () => reportGate,
      },
    ];
    reportFileInput.dispatchEvent({ type: "change" });
    await new Promise((r) => setTimeout(r, 5));
    const assetSelectEl = domEnv.byId.get("assessment-asset");
    assetSelectEl.value = "a2";
    assetSelectEl.dispatchEvent(new Event("change"));
    resolveReportFile(
      JSON.stringify({
        version: 1,
        assets: [{ id: "imp-1", name: "https://imported.example.org", scope: "" }],
        findings: [],
        checks: [],
      })
    );
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(domEnv.byId.get("assessment-report-message").textContent, "Отчёт открыт.");
    const loadedSaved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(loadedSaved.report.assets[0].name, "https://imported.example.org");
  });

  it("enforces >4 MiB report file & >32 outcomes bounds in checkedReport and supports PUT/PATCH/DELETE queue pause/stop with source==='ui' sync", async () => {
    // 1. readJsonFile enforces MAX_REPORT_BYTES (4 MiB)
    assert.equal(MAX_REPORT_BYTES, 4 * 1024 * 1024);
    await assert.rejects(
      () => readJsonFile({ size: MAX_REPORT_BYTES + 1, text: async () => "{}" }),
      /4096 КиБ/
    );

    // 2. checkedReport rejects >32 outcomes and >MAX_ASSETS / >MAX_FINDINGS / >MAX_CHECKS bounds
    const makeOutcome = () => ({ scenario: "headers", status: "clear", detail: "ok" });
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: [],
          checks: [
            {
              assetId: "a1",
              kind: "active",
              at: "2026-12-06T12:00:00.000Z",
              count: 0,
              summary: "too many outcomes",
              outcomes: Array.from({ length: MAX_OUTCOMES + 1 }, makeOutcome),
            },
          ],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: Array.from({ length: MAX_ASSETS + 1 }, (_, i) => ({
            id: `a-${i}`,
            name: `https://a-${i}.example.org`,
            scope: "",
          })),
          findings: [],
          checks: [],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: Array.from({ length: MAX_FINDINGS + 1 }, (_, i) => ({
            id: `f-${i}`,
            assetId: "a1",
            source: "manual",
            rule: "MANUAL",
            severity: "low",
            title: "t",
            evidence: "e",
            recommendation: "",
            status: "open",
            updatedAt: "2026-12-06T12:00:00.000Z",
          })),
          checks: [],
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );
    assert.throws(
      () =>
        checkedReport({
          version: 1,
          assets: [{ id: "a1", name: "https://staging.example.org", scope: "" }],
          findings: [],
          checks: Array.from({ length: MAX_CHECKS + 1 }, () => ({
            assetId: "a1",
            kind: "http",
            at: "2026-12-06T12:00:00.000Z",
            count: 0,
            summary: "ok",
          })),
        }),
      /Повреждённый или неподдерживаемый отчёт/
    );

    // 3. Queue Pause/Stop with mutating methods (PUT/PATCH/DELETE) + remote source === 'ui' SSE sync
    const putPayload = buildActivePayload({
      url: "https://staging.example.org/items/1",
      methodValue: "PUT:json",
      body: '{"name":"x"}',
      parameter: "name",
      scenarios: ["reflection"],
      delayMs: "0",
    });
    assert.equal(putPayload.request_method, "PUT");
    const delPayload = buildActivePayload({
      url: "https://staging.example.org/items/1",
      methodValue: "DELETE:json",
      body: '{"confirm":"yes"}',
      parameter: "confirm",
      scenarios: ["reflection"],
      delayMs: "0",
    });
    assert.equal(delPayload.request_method, "DELETE");

    let runCalls = [];
    let cancelCalls = 0;
    let sseController = null;
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-mut-q", state_seq: 1 }), { status: 200 });
      }
      if (url === "/api/assessment/catalog" || url === "/api/scope") {
        return new Response("{}", { status: 200 });
      }
      if (url === "/api/events") {
        const stream = new ReadableStream({
          start(controller) {
            sseController = controller;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }
      if (url === "/api/assessment/cancel") {
        cancelCalls += 1;
        return new Response(JSON.stringify({ ok: true, cancelling: true }), { status: 200 });
      }
      const parsedBody = JSON.parse(init.body);
      runCalls.push(parsedBody);
      return new Response(
        JSON.stringify({
          requests: 1,
          method: parsedBody.request_method,
          results: [{ scenario: "reflection", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
        }),
        { status: 200 }
      );
    };

    const page = initAssessmentPage({ initAuth: true, enableLiveSync: true });
    await page.syncReady;
    await new Promise((r) => setTimeout(r, 15));

    domEnv.byId.get("assessment-asset-name").value = "https://staging.example.org/orders";
    domEnv.byId.get("assessment-asset-form").dispatchEvent({ type: "submit" });

    const methodEl = domEnv.byId.get("assessment-active-method");
    methodEl.value = "PATCH:json";
    methodEl.dispatchEvent(new Event("change"));
    domEnv.byId.get("assessment-active-body").value = '{"note":"ok"}';
    domEnv.byId.get("assessment-active-parameter").value = "note";
    for (const cb of domEnv.byId.get("assessment-active-form").querySelectorAll('input[name="scenario"]')) {
      cb.checked = cb.value === "reflection";
    }
    domEnv.byId.get("assessment-active-delay").value = "20";
    domEnv.byId.get("assessment-active-queue").value =
      "https://staging.example.org/orders/1\nhttps://staging.example.org/orders/2";

    const startBtn = domEnv.byId.get("assessment-active-start-queue");
    const pauseBtn = domEnv.byId.get("assessment-active-pause-queue");
    const resumeBtn = domEnv.byId.get("assessment-active-resume-queue");
    const cancelBtn = domEnv.byId.get("assessment-active-cancel-queue");

    startBtn.click();
    await new Promise((r) => setTimeout(r, 5));
    pauseBtn.click();
    assert.equal(pauseBtn.disabled, true);
    assert.equal(resumeBtn.disabled, false);

    await new Promise((r) => setTimeout(r, 25));
    assert.equal(runCalls.length, 1);
    assert.equal(runCalls[0].request_method, "PATCH");

    // Simulate remote UI SSE assessment_finished while local mutating queue is paused (suppressed while busy)
    const enc = new TextEncoder();
    sseController.enqueue(
      enc.encode(
        `event: assessment_finished\ndata: ${JSON.stringify({
          state_seq: 2,
          run_id: "remote-ui-mut-1",
          source: "ui",
          mode: "api",
          url: "https://staging.example.org/orders/remote",
          status: "completed",
          results: [{ scenario: "mass_assignment", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
          requests: 1,
        })}\n\n`
      )
    );
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(domEnv.byId.get("assessment-sync-message").textContent, "");

    // Stop paused PATCH queue -> emits /api/assessment/cancel and preserves 1 recorded check
    cancelBtn.click();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(cancelCalls, 1);
    assert.match(domEnv.byId.get("assessment-active-message").textContent, /Серия отменена после 1 проверок/);

    // Now that local queue is idle, a subsequent remote source === 'ui' completion surfaces sync banner without duplicating checks
    sseController.enqueue(
      enc.encode(
        `event: assessment_finished\ndata: ${JSON.stringify({
          state_seq: 3,
          run_id: "remote-ui-mut-2",
          source: "ui",
          mode: "api",
          url: "https://staging.example.org/orders/remote-2",
          status: "completed",
          results: [{ scenario: "mass_assignment", status: "clear", detail: "PATCH HTTP 200" }],
          findings: [],
          requests: 1,
        })}\n\n`
      )
    );
    await new Promise((r) => setTimeout(r, 15));
    assert.match(domEnv.byId.get("assessment-sync-message").textContent, /другой вкладке завершена/i);
    const saved = JSON.parse(domEnv.sessionStore.getItem("qwen-ui-assessment-v1"));
    assert.equal(saved.report.checks.length, 1);
    assert.equal(saved.report.checks[0].method, "PATCH");
  });

  it("falls back to HTTP /api/state?since_seq polling in assessment_sync when SSE drops and stops polling once SSE recovers", async () => {
    const timers = [];
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    let fakeId = 70000;
    const clearedIds = new Set();
    globalThis.setTimeout = (fn, delay, ...args) => {
      if (delay >= 500) {
        const id = ++fakeId;
        timers.push({ id, fn, delay, args });
        return id;
      }
      return origSetTimeout(fn, delay, ...args);
    };
    globalThis.clearTimeout = (id) => {
      if (typeof id === "number" && id >= 70000) {
        clearedIds.add(id);
        return;
      }
      origClearTimeout(id);
    };

    try {
      domEnv.restore();
      domEnv = installMockDom({ search: "?token=assess-poll-tok", cookieEnabled: false });
      installAssessmentDom(domEnv);
      domEnv.byId.get("assessment-scope-viewer").open = true;

      const stateUrls = [];
      let sseMode = "fallback";
      let pollCounter = 0;
      globalThis.fetch = async (url) => {
        if (url === "/api/events") {
          if (sseMode === "fallback") {
            return new Response("busy", { status: 503 });
          }
          const enc = new TextEncoder();
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(enc.encode(`event: snapshot\ndata: ${JSON.stringify({ state_seq: 10, csrf_token: "csrf-rec" })}\n\n`));
            },
          });
          return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } });
        }
        if (String(url).startsWith("/api/state")) {
          stateUrls.push(url);
          pollCounter += 1;
          if (pollCounter === 1) {
            return new Response(
              JSON.stringify({
                state_seq: 9,
                csrf_token: "csrf-poll-9",
                scope: { content: "## Разрешённые цели\n- http://127.0.0.1:9999", dirty_since_session: false },
              }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({ unchanged: true, state_seq: 9, csrf_token: "csrf-poll-9" }),
            { status: 200 }
          );
        }
        if (url === "/api/assessment/catalog") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response("{}", { status: 200 });
      };

      initAssessmentPage({ initAuth: true, enableLiveSync: true });
      await new Promise((r) => origSetTimeout(r, 25));

      // First fallback poll hit /api/state and updated open scope viewer
      assert.equal(stateUrls[0], "/api/state");
      assert.match(domEnv.byId.get("assessment-scope-raw").textContent, /127\.0\.0\.1:9999/);

      // Second scheduled poll tick uses ?since_seq=9 and handles unchanged: true cleanly
      const pollTimer = timers.find((t) => !clearedIds.has(t.id) && t.delay === 1500);
      assert.ok(pollTimer, "Expected assessment HTTP poll timer");
      clearedIds.add(pollTimer.id);
      await pollTimer.fn();
      assert.equal(stateUrls[1], "/api/state?since_seq=9");
      assert.match(domEnv.byId.get("assessment-scope-raw").textContent, /127\.0\.0\.1:9999/);

      // When SSE recovers, polling stops cleanly
      sseMode = "ok";
      const sseRetry = timers.find((t) => !clearedIds.has(t.id) && t.delay === 800);
      assert.ok(sseRetry, "Expected SSE retry timer");
      clearedIds.add(sseRetry.id);
      sseRetry.fn();
      await new Promise((r) => origSetTimeout(r, 25));
      const activePollTimers = timers.filter((t) => !clearedIds.has(t.id) && t.delay === 1500);
      assert.equal(activePollTimers.length, 0);
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  });
});

describe("VncClient RFB 3.8 protocol", () => {
  function makeTestCanvas() {
    const ops = [];
    const ctx = {
      createImageData(w, h) {
        return { width: w, height: h, data: new Uint8ClampedArray(w * h * 4) };
      },
      putImageData(img, x, y) {
        ops.push({ type: "putImageData", x, y, width: img.width, height: img.height, data: new Uint8Array(img.data) });
      },
      drawImage(_src, sx, sy, sw, sh, dx, dy, dw, dh) {
        ops.push({ type: "drawImage", sx, sy, sw, sh, dx, dy, dw, dh });
      },
    };
    const canvas = {
      width: 0,
      height: 0,
      getContext(kind) {
        return kind === "2d" ? ctx : null;
      },
    };
    return { canvas, ctx, ops };
  }

  function makeFakeWebSocketClass() {
    const instances = [];
    class FakeWebSocket {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSING = 2;
      static CLOSED = 3;

      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = FakeWebSocket.CONNECTING;
        this.sent = [];
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
        instances.push(this);
      }

      send(data) {
        this.sent.push(new Uint8Array(data));
      }

      close(code = 1000, reason = "") {
        if (this.readyState === FakeWebSocket.CLOSED) return;
        this.readyState = FakeWebSocket.CLOSED;
        this.onclose?.({ code, reason, wasClean: true });
      }

      triggerOpen() {
        this.readyState = FakeWebSocket.OPEN;
        this.onopen?.({});
      }

      triggerMessage(bytes) {
        const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        this.onmessage?.({ data: u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) });
      }
    }
    return { FakeWebSocket, instances };
  }

  function buildServerInit(width, height, name = "QwenBrowser") {
    const nameBytes = new TextEncoder().encode(name);
    const buf = new Uint8Array(24 + nameBytes.length);
    const dv = new DataView(buf.buffer);
    dv.setUint16(0, width, false);
    dv.setUint16(2, height, false);
    buf[4] = 32; // bpp
    buf[5] = 24; // depth
    buf[6] = 0;  // little endian
    buf[7] = 1;  // true-color
    dv.setUint16(8, 255, false);
    dv.setUint16(10, 255, false);
    dv.setUint16(12, 255, false);
    buf[14] = 0;
    buf[15] = 8;
    buf[16] = 16;
    dv.setUint32(20, nameBytes.length, false);
    buf.set(nameBytes, 24);
    return buf;
  }

  it("completes RFB 3.8 handshake, renders Raw/CopyRect/Zlib frames, handles resize/pause/clipboard, and tears down zlib without Z_BUF_ERROR", async () => {
    const { VncClient, domEventToKeysym } = await import("../web/modules/vnc_client.js");
    const zlib = await import("node:zlib");
    const { FakeWebSocket, instances } = makeFakeWebSocketClass();
    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWebSocket;

    const { canvas, ops } = makeTestCanvas();
    const resizes = [];
    const states = [];
    const errors = [];
    const unhandled = [];
    const onUnhandled = (err) => unhandled.push(err);
    process.on("unhandledRejection", onUnhandled);

    try {
      const client = new VncClient(canvas, {
        onResize: (w, h) => resizes.push([w, h]),
        onStateChange: (st) => states.push(st),
        onError: (e) => errors.push(e),
      });

      client.connect("ws://127.0.0.1:9999/api/browser/ws?ticket=abc");
      assert.equal(instances.length, 1);
      const ws = instances[0];
      assert.equal(ws.binaryType, "arraybuffer");

      ws.triggerOpen();
      ws.triggerMessage(new TextEncoder().encode("RFB 003.008\n"));
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(new TextDecoder().decode(ws.sent.shift()), "RFB 003.008\n");

      // Security types: count=1, type=1 (None)
      ws.triggerMessage(new Uint8Array([1, 1]));
      await new Promise((r) => setTimeout(r, 10));
      assert.deepEqual(Array.from(ws.sent.shift()), [1]);

      // SecurityResult OK (0)
      ws.triggerMessage(new Uint8Array([0, 0, 0, 0]));
      await new Promise((r) => setTimeout(r, 10));
      // ClientInit (shared=1)
      assert.deepEqual(Array.from(ws.sent.shift()), [1]);

      // ServerInit 4x4 split into two tiny TCP/WS chunks to verify byte queue reassembly
      const initPkt = buildServerInit(4, 4, "Test");
      ws.triggerMessage(initPkt.subarray(0, 9));
      ws.triggerMessage(initPkt.subarray(9));
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(canvas.width, 4);
      assert.equal(canvas.height, 4);
      assert.deepEqual(resizes[0], [4, 4]);
      assert.equal(states.at(-1), "connected");

      // Client sent SetPixelFormat, SetEncodings, initial non-incremental FramebufferUpdateRequest
      const postInitSent = ws.sent.splice(0);
      assert.ok(postInitSent.some((m) => m[0] === 0), "Expected SetPixelFormat");
      assert.ok(postInitSent.some((m) => m[0] === 2), "Expected SetEncodings");
      assert.ok(postInitSent.some((m) => m[0] === 3 && m[1] === 0), "Expected initial non-incremental FBU request");

      // FramebufferUpdate with 2 rectangles: Raw (2x2 at 0,0) + CopyRect (2x2 from 0,0 to 2,2)
      const rawPixels = new Uint8Array(2 * 2 * 4);
      for (let i = 0; i < 4; i++) {
        rawPixels[i * 4] = 10 + i;
        rawPixels[i * 4 + 1] = 20 + i;
        rawPixels[i * 4 + 2] = 30 + i;
        rawPixels[i * 4 + 3] = 0; // padding byte -> alpha must be clamped to 255
      }
      const fbu1 = new Uint8Array(4 + 12 + rawPixels.length + 12 + 4);
      const dv1 = new DataView(fbu1.buffer);
      fbu1[0] = 0; // FramebufferUpdate
      dv1.setUint16(2, 2, false); // 2 rects
      // Rect 0: Raw
      dv1.setUint16(4, 0, false);
      dv1.setUint16(6, 0, false);
      dv1.setUint16(8, 2, false);
      dv1.setUint16(10, 2, false);
      dv1.setInt32(12, 0, false);
      fbu1.set(rawPixels, 16);
      // Rect 1: CopyRect
      const r1Off = 16 + rawPixels.length;
      dv1.setUint16(r1Off, 2, false);
      dv1.setUint16(r1Off + 2, 2, false);
      dv1.setUint16(r1Off + 4, 2, false);
      dv1.setUint16(r1Off + 6, 2, false);
      dv1.setInt32(r1Off + 8, 1, false);
      dv1.setUint16(r1Off + 12, 0, false);
      dv1.setUint16(r1Off + 14, 0, false);
      ws.triggerMessage(fbu1);
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(ops[0].type, "putImageData");
      assert.equal(ops[0].data[0], 10);
      assert.equal(ops[0].data[3], 255);
      assert.equal(ops[1].type, "drawImage");
      assert.equal(ops[1].dx, 2);

      // Next FramebufferUpdate: Zlib encoding (6) with 2 sequential Z_SYNC_FLUSH rectangles
      const deflater = zlib.createDeflate();
      const deflateSyncFlush = (input) =>
        new Promise((resolve, reject) => {
          const chunks = [];
          const onData = (c) => chunks.push(c);
          deflater.on("data", onData);
          deflater.once("error", reject);
          deflater.write(input);
          deflater.flush(zlib.constants.Z_SYNC_FLUSH, () => {
            deflater.off("data", onData);
            resolve(Buffer.concat(chunks));
          });
        });

      const zRaw1 = new Uint8Array([99, 100, 101, 0]); // 1x1 pixel
      const zComp1 = await deflateSyncFlush(zRaw1);
      const zRaw2 = new Uint8Array([200, 201, 202, 0]); // 1x1 pixel
      const zComp2 = await deflateSyncFlush(zRaw2);

      const fbuZ = new Uint8Array(4 + (12 + 4 + zComp1.length) + (12 + 4 + zComp2.length));
      const dvZ = new DataView(fbuZ.buffer);
      fbuZ[0] = 0;
      dvZ.setUint16(2, 2, false);
      let off = 4;
      for (const [rx, ry, zc] of [
        [1, 0, zComp1],
        [2, 0, zComp2],
      ]) {
        dvZ.setUint16(off, rx, false);
        dvZ.setUint16(off + 2, ry, false);
        dvZ.setUint16(off + 4, 1, false);
        dvZ.setUint16(off + 6, 1, false);
        dvZ.setInt32(off + 8, 6, false);
        dvZ.setUint32(off + 12, zc.length, false);
        fbuZ.set(zc, off + 16);
        off += 16 + zc.length;
      }
      ws.triggerMessage(fbuZ);
      await new Promise((r) => setTimeout(r, 40));

      const putOps = ops.filter((o) => o.type === "putImageData");
      assert.equal(putOps.length, 3);
      assert.equal(putOps[1].x, 1);
      assert.equal(putOps[1].data[0], 99);
      assert.equal(putOps[1].data[3], 255);
      assert.equal(putOps[2].x, 2);
      assert.equal(putOps[2].data[0], 200);

      // DesktopSize (-223) + ExtendedDesktopSize (-308)
      const fbuResize = new Uint8Array(4 + 12);
      const dvR = new DataView(fbuResize.buffer);
      fbuResize[0] = 0;
      dvR.setUint16(2, 1, false);
      dvR.setUint16(8, 800, false);
      dvR.setUint16(10, 600, false);
      dvR.setInt32(12, -223, false);
      ws.triggerMessage(fbuResize);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(canvas.width, 800);
      assert.equal(canvas.height, 600);
      assert.deepEqual(resizes.at(-1), [800, 600]);

      const fbuExtResize = new Uint8Array(4 + 12 + 4 + 16);
      const dvER = new DataView(fbuExtResize.buffer);
      fbuExtResize[0] = 0;
      dvER.setUint16(2, 1, false);
      dvER.setUint16(8, 1280, false);
      dvER.setUint16(10, 800, false);
      dvER.setInt32(12, -308, false);
      fbuExtResize[16] = 1; // 1 screen struct
      ws.triggerMessage(fbuExtResize);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(canvas.width, 1280);
      assert.equal(canvas.height, 800);

      // Pause/Resume requests full non-incremental FBU
      ws.sent.length = 0;
      client.setPaused(true);
      client.setPaused(false);
      assert.ok(ws.sent.some((m) => m[0] === 3 && m[1] === 0), "Unpausing must request full FBU");

      // Clipboard CutText
      ws.sent.length = 0;
      client.sendClientCutText("abc");
      assert.equal(ws.sent.length, 1);
      assert.equal(ws.sent[0][0], 6);
      assert.equal(new DataView(ws.sent[0].buffer).getUint32(4, false), 3);
      assert.equal(new TextDecoder().decode(ws.sent[0].subarray(8)), "abc");

      // Keysym mapping including Cyrillic + Ctrl-Russian fallback
      assert.equal(domEventToKeysym({ key: "Enter", code: "Enter" }), 0xff0d);
      assert.equal(domEventToKeysym({ key: "ArrowLeft", code: "ArrowLeft" }), 0xff51);
      assert.equal(domEventToKeysym({ key: "A", code: "KeyA" }), 0x41);
      assert.equal(domEventToKeysym({ key: "я", code: "KeyZ" }), 0x01000000 | "я".codePointAt(0));
      assert.equal(
        domEventToKeysym({ key: "с", code: "KeyC", ctrlKey: true, altKey: false }),
        "c".codePointAt(0)
      );

      // Disconnect mid-stream after Zlib frames must NOT throw or reject with Z_BUF_ERROR
      client.disconnect();
      await new Promise((r) => setTimeout(r, 30));
      assert.deepEqual(errors, []);
      assert.deepEqual(unhandled, []);
      deflater.destroy();
    } finally {
      process.off("unhandledRejection", onUnhandled);
      globalThis.WebSocket = origWS;
    }
  });
});

describe("Embedded browser layout, state, and takeover banner (Task C7)", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(() => {
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("normalizes browser_enabled, browser_takeover, and active_tool in DEFAULT_STATE and store", () => {
    assert.equal(DEFAULT_STATE.session.browser_enabled, false);
    assert.equal(DEFAULT_STATE.session.browser_takeover, false);
    assert.equal(DEFAULT_STATE.session.active_tool, null);

    applyState({
      state_seq: 1,
      session: {
        status: "running",
        phase: "waiting_takeover",
        browser_enabled: true,
        browser_takeover: true,
        active_tool: { name: "browser_navigate", target: "https://example.com" },
        flags: {},
      },
    });
    assert.equal(store.state.session.browser_enabled, true);
    assert.equal(store.state.session.browser_takeover, true);
    assert.equal(store.state.session.active_tool.name, "browser_navigate");
  });

  it("renderHeader and renderPhaseBanner surface waiting_takeover and hide #phase-return-browser-btn when idle", () => {
    store.state.session.status = "running";
    store.state.session.phase = "waiting_takeover";
    store.state.session.browser_enabled = true;
    store.state.session.browser_takeover = true;

    renderHeader();
    renderPhaseBanner();

    assert.equal(els.headerPhasePill.hidden, false);
    assert.equal(els.headerPhasePill.classList.contains("phase-waiting"), true);
    assert.equal(els.phaseBanner.hidden, false);
    assert.equal(els.phaseBanner.classList.contains("phase-waiting"), true);
    assert.equal(els.cancelTurnBtn.hidden, false);
    assert.equal(els.phaseReturnBrowserBtn.hidden, false);

    // Transition back to idle: must clear both banner and #phase-return-browser-btn
    store.state.session.phase = "idle";
    renderHeader();
    renderPhaseBanner();
    assert.equal(els.phaseBanner.hidden, true);
    assert.equal(els.phaseReturnBrowserBtn.hidden, true);
    assert.equal(els.cancelTurnBtn.hidden, true);
  });

  it("syncBackgroundInertness marks #browser-pane inert when mobile sidebar is open", () => {
    const origMatchMedia = domEnv.win.matchMedia;
    domEnv.win.matchMedia = () => ({ matches: true, addEventListener() {} });
    try {
      initSidebarResponsiveness();
      openMobileSidebar();
      assert.equal(els.topbar.inert, true);
      assert.equal(els.mainPane.inert, true);
      assert.equal(els.browserPane.inert, true);

      closeMobileSidebar({ restoreFocus: false });
      assert.equal(els.browserPane.inert, false);
    } finally {
      domEnv.win.matchMedia = origMatchMedia;
      initSidebarResponsiveness();
    }
  });
});

describe("Browser pane integration, canvas key guards, takeover, and WS lifecycle (Task C8)", () => {
  let domEnv;

  beforeEach(() => {
    resetStateStoreForTest();
    resetModalStateForTest();
    resetTransportStateForTest();
    domEnv = installMockDom();
    installWorkbenchElements(domEnv);
    refreshEls();
  });

  afterEach(async () => {
    try {
      const mod = await import("../web/modules/browser_pane.js");
      mod.resetBrowserPaneForTest();
    } catch {
      // Module may not exist during TDD Red phase
    }
    resetTransportStateForTest();
    resetModalStateForTest();
    resetStateStoreForTest();
    domEnv.restore();
    refreshEls();
  });

  it("isBrowserViewportTarget detects #browser-canvas and handleGlobalKeydown skips y/n/Escape when canvas is focused", async () => {
    const { isBrowserViewportTarget } = await import("../web/modules/utils.js");
    assert.equal(typeof isBrowserViewportTarget, "function");
    assert.equal(isBrowserViewportTarget(els.browserCanvas), true);
    assert.equal(isBrowserViewportTarget(domEnv.doc.body), false);
    assert.equal(isBrowserViewportTarget(els.composerInput), false);

    const submitted = [];
    setMemoryAuthToken("tok-apr");
    globalThis.fetch = async (url, init = {}) => {
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-gd" }), { status: 200 });
      }
      if (url === "/api/chat/approve") {
        submitted.push(JSON.parse(init.body || "{}"));
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    store.state.session.status = "running";
    store.state.session.phase = "waiting_approval";
    store.state.pending_approval = { id: "apr-vnc-guard", tool: "bash", args: { cmd: "id" } };
    store.approvalAppearedAt = Date.now() - 5000;

    // Pressing y, n, Cyrillic н/т, or Escape while #browser-canvas is focused must NOT resolve approval
    for (const key of ["y", "n", "н", "т", "Escape"]) {
      handleGlobalKeydown({
        key,
        target: els.browserCanvas,
        preventDefault() {},
      });
    }
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(submitted.length, 0);

    // Same key on document.body still resolves approval
    handleGlobalKeydown({
      key: "y",
      target: domEnv.doc.body,
      preventDefault() {},
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(submitted.length, 1);
    assert.deepEqual(submitted[0], { id: "apr-vnc-guard", allow: true });
  });

  it("browser_pane connects via single-use ticket (no token in WS URL), enforces takeover/modal/privacy/focus/auth/pagehide guards", async () => {
    const {
      initBrowserPane,
      renderBrowserPane,
      toggleBrowserPane,
      toggleBrowserTakeover,
      setBrowserMasked,
      handleBrowserAuthFailure,
      handleBrowserPageHide,
    } = await import("../web/modules/browser_pane.js");

    els.browserCanvas.getContext = () => ({
      createImageData: (w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: () => {},
      drawImage: () => {},
    });

    const wsInstances = [];
    class FakeWS {
      static OPEN = 1;
      constructor(url) {
        this.url = url;
        this.binaryType = "blob";
        this.readyState = 1;
        this.sent = [];
        this.closed = false;
        wsInstances.push(this);
        queueMicrotask(() => this.onopen?.({}));
      }
      send(data) {
        this.sent.push(new Uint8Array(data));
      }
      close() {
        if (this.closed) return;
        this.closed = true;
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "closed" });
      }
    }
    const origWS = globalThis.WebSocket;
    globalThis.WebSocket = FakeWS;

    const apiCalls = [];
    setMemoryAuthToken("secret-session-tok");
    globalThis.fetch = async (url, init = {}) => {
      const body = init.body ? JSON.parse(init.body) : null;
      apiCalls.push({ url, body });
      if (url === "/api/state") {
        return new Response(JSON.stringify({ csrf_token: "csrf-bp" }), { status: 200 });
      }
      if (url === "/api/browser/ws-ticket") {
        return new Response(JSON.stringify({ ok: true, ticket: "ws-tick-1", ttl_seconds: 30 }), { status: 200 });
      }
      if (url === "/api/browser/takeover") {
        return new Response(
          JSON.stringify({
            state_seq: 99,
            session: {
              ...store.state.session,
              browser_takeover: Boolean(body?.enabled),
              phase: body?.enabled ? "waiting_takeover" : "running_tool",
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    try {
      initBrowserPane();

      // 1) Stopped/seccomp session: opening pane shows offline overlay and does NOT request ws-ticket
      store.state.session.status = "running";
      store.state.session.browser_enabled = false;
      await toggleBrowserPane();
      assert.equal(els.browserPane.hidden, false);
      assert.equal(els.appShell.classList.contains("browser-open"), true);
      assert.equal(els.browserOfflineOverlay.hidden, false);
      assert.equal(apiCalls.filter((c) => c.url === "/api/browser/ws-ticket").length, 0);

      // 2) Enable browser: requests single-use ticket and connects WS without auth token in URL
      store.state.session.browser_enabled = true;
      await renderBrowserPane();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(apiCalls.filter((c) => c.url === "/api/browser/ws-ticket").length, 1);
      assert.equal(wsInstances.length, 1);
      assert.match(wsInstances[0].url, /\/api\/browser\/ws\?ticket=ws-tick-1$/);
      assert.equal(wsInstances[0].url.includes("secret-session-tok"), false);

      // Drive RFB handshake to connected (800x600 canvas)
      const ws = wsInstances[0];
      ws.onmessage?.({ data: new TextEncoder().encode("RFB 003.008\n").buffer });
      await new Promise((r) => setTimeout(r, 10));
      ws.onmessage?.({ data: new Uint8Array([1, 1]).buffer });
      await new Promise((r) => setTimeout(r, 10));
      ws.onmessage?.({ data: new Uint8Array([0, 0, 0, 0]).buffer });
      await new Promise((r) => setTimeout(r, 10));
      const si = new Uint8Array(24);
      const dv = new DataView(si.buffer);
      dv.setUint16(0, 800, false);
      dv.setUint16(2, 600, false);
      si[4] = 32; si[5] = 24; si[7] = 1;
      dv.setUint16(8, 255, false); dv.setUint16(10, 255, false); dv.setUint16(12, 255, false);
      ws.onmessage?.({ data: si.buffer });
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(els.browserOfflineOverlay.hidden, true);
      assert.equal(els.browserPaneResolution.textContent, "800×600");

      // 3) Read-only observation mode ignores keyboard/pointer events on canvas
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "a", code: "KeyA", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);

      // 4) Toggle takeover -> enables keyboard/pointer input forwarding with scaled coordinates
      await toggleBrowserTakeover(true);
      assert.equal(store.state.session.browser_takeover, true);
      assert.equal(els.browserTakeoverBtn.getAttribute("aria-pressed"), "true");

      els.browserCanvas.getBoundingClientRect = () => ({ left: 100, top: 50, width: 400, height: 300 });
      let preventCalled = false;
      els.browserCanvas.dispatchEvent({
        type: "mousedown",
        button: 0,
        clientX: 300,
        clientY: 200,
        preventDefault() { preventCalled = true; },
        stopPropagation() {},
      });
      assert.equal(preventCalled, true);
      const ptrPkt = ws.sent.find((b) => b[0] === 5);
      assert.ok(ptrPkt, "Expected RFB PointerEvent");
      const pdv = new DataView(ptrPkt.buffer);
      assert.equal(pdv.getUint16(2, false), 400); // half of 800
      assert.equal(pdv.getUint16(4, false), 300); // half of 600

      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "Shift", code: "ShiftLeft", location: 1, preventDefault() {}, stopPropagation() {} });
      assert.ok(ws.sent.some((b) => b[0] === 4 && b[1] === 1));

      // Modal gating: opening logsModal suppresses canvas input
      ws.sent.length = 0;
      els.logsModal.hidden = false;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "x", code: "KeyX", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);
      els.logsModal.hidden = true;

      // Blur releases held Shift key
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "blur" });
      assert.ok(ws.sent.some((b) => b[0] === 4 && b[1] === 0));

      // Privacy mask shows overlay and pauses stream
      setBrowserMasked(true);
      assert.equal(els.browserPrivacyOverlay.hidden, false);
      ws.sent.length = 0;
      els.browserCanvas.dispatchEvent({ type: "keydown", key: "z", code: "KeyZ", preventDefault() {}, stopPropagation() {} });
      assert.equal(ws.sent.length, 0);
      setBrowserMasked(false);
      assert.equal(els.browserPrivacyOverlay.hidden, true);

      // Ctrl+Shift+Escape releases focus cleanly
      els.browserCanvas.focus();
      els.browserCanvas.dispatchEvent({
        type: "keydown",
        key: "Escape",
        code: "Escape",
        ctrlKey: true,
        shiftKey: true,
        preventDefault() {},
        stopPropagation() {},
      });
      assert.notEqual(domEnv.doc.activeElement, els.browserCanvas);

      handleBrowserPageHide();
      assert.equal(ws.closed, true);

      // Auth failure disconnects and prevents reconnect even when toggle/open is triggered
      handleBrowserAuthFailure();
      els.browserPane.hidden = true;
      store.browserPaneOpen = false;
      await toggleBrowserPane();
      assert.equal(wsInstances.length, 1);
    } finally {
      globalThis.WebSocket = origWS;
    }
  });
});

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
});




