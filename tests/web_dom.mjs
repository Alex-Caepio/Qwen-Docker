import { refreshEls } from "../web/modules/dom.js";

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
      (name === "open" && Boolean(el.open)) ||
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
    this.returnValue = "";
    this.inert = false;
    this.isContentEditable = false;
    this._tabIndex = 0;
    this._tabIndexSet = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.clientHeight = 0;
    const styleProps = new Map();
    this.style = {
      setProperty(k, v) {
        const key = String(k);
        const val = String(v ?? "");
        styleProps.set(key, val);
        this[key] = val;
      },
      removeProperty(k) {
        const key = String(k);
        const prev = styleProps.get(key) || "";
        styleProps.delete(key);
        delete this[key];
        return prev;
      },
      getPropertyValue(k) {
        return styleProps.get(String(k)) || "";
      },
    };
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

  showModal() {
    this.open = true;
    this.returnValue = "";
  }

  close(returnValue = "") {
    this.returnValue = String(returnValue ?? "");
    this.open = false;
    this.dispatchEvent({ type: "close", target: this });
  }

  setPointerCapture() {}

  releasePointerCapture() {}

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

  getBoundingClientRect() {
    if (this._boundingRect) return { ...this._boundingRect };
    if (this.tagName === "CANVAS") {
      return { left: 0, top: 0, right: 400, bottom: 300, width: 400, height: 300, x: 0, y: 0 };
    }
    if (this.id === "topbar" || this.tagName === "HEADER") {
      return { left: 0, top: 0, right: 1200, bottom: 64, width: 1200, height: 64, x: 0, y: 0 };
    }
    if (this.id === "browser-pane") {
      return { left: 720, top: 64, right: 1200, bottom: 664, width: 480, height: 600, x: 720, y: 64 };
    }
    if (this.tagName === "DIALOG") {
      return { left: 100, right: 500, top: 100, bottom: 400, width: 400, height: 300, x: 100, y: 100 };
    }
    return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0 };
  }

  async requestFullscreen() {
    if (!this.ownerDocument) return;
    this.ownerDocument.fullscreenElement = this;
    this.ownerDocument.dispatchEvent({ type: "fullscreenchange", target: this });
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

class MockHTMLCanvasElement extends MockElement {
  constructor(ownerDocument = null) {
    super("canvas", ownerDocument);
  }

  toBlob(callback, type = "image/png") {
    if (typeof callback === "function") {
      callback(new Blob([new Uint8Array([137, 80, 78, 71])], { type: type || "image/png" }));
    }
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

export function installMockDom(options = {}) {
  const {
    elementSpecs = [],
    search = "",
    cookieEnabled = true,
  } = options;
  const hasExplicitConfirm = Object.hasOwn(options, "confirmFn");
  const hasExplicitPrompt = Object.hasOwn(options, "promptFn");
  let confirmImpl = hasExplicitConfirm ? options.confirmFn : () => true;
  let promptImpl = hasExplicitPrompt ? options.promptFn : () => null;
  let confirmOverridden = Boolean(hasExplicitConfirm);
  let promptOverridden = Boolean(hasExplicitPrompt);
  const prevDescriptors = {
    document: Object.getOwnPropertyDescriptor(globalThis, "document"),
    window: Object.getOwnPropertyDescriptor(globalThis, "window"),
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator"),
    localStorage: Object.getOwnPropertyDescriptor(globalThis, "localStorage"),
    sessionStorage: Object.getOwnPropertyDescriptor(globalThis, "sessionStorage"),
    Option: Object.getOwnPropertyDescriptor(globalThis, "Option"),
    EventSource: Object.getOwnPropertyDescriptor(globalThis, "EventSource"),
    BroadcastChannel: Object.getOwnPropertyDescriptor(globalThis, "BroadcastChannel"),
    ResizeObserver: Object.getOwnPropertyDescriptor(globalThis, "ResizeObserver"),
    HTMLCanvasElement: Object.getOwnPropertyDescriptor(globalThis, "HTMLCanvasElement"),
    fetch: Object.getOwnPropertyDescriptor(globalThis, "fetch"),
  };

  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();
  const resizeObservers = new Set();

  const doc = {
    hidden: false,
    fullscreenElement: null,
    activeElement: null,
    documentElement: null,
    body: null,
    createElement(tag) {
      return String(tag || "").toLowerCase() === "canvas"
        ? new MockHTMLCanvasElement(doc)
        : new MockElement(tag, doc);
    },
    async exitFullscreen() {
      if (!doc.fullscreenElement) return;
      doc.fullscreenElement = null;
      doc.dispatchEvent({ type: "fullscreenchange", target: doc });
    },
    createTextNode(text) {
      return new MockTextNode(text);
    },
    createDocumentFragment() {
      return new MockDocumentFragment();
    },
    getElementById(id) {
      if (byId.has(id)) return byId.get(id);
      const findId = (node) => {
        if (!node || node.nodeType !== 1) return null;
        if (node.id === id) return node;
        for (const child of node.childNodes || []) {
          const hit = findId(child);
          if (hit) return hit;
        }
        return null;
      };
      return findId(doc.body);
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
    const el = doc.createElement(tag);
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
  Object.defineProperty(win, "confirm", {
    configurable: true,
    enumerable: true,
    get() {
      if (typeof confirmImpl === "function" && confirmOverridden) {
        confirmImpl.__qwenMockOverride = true;
      }
      return confirmImpl;
    },
    set(fn) {
      confirmImpl = fn;
      confirmOverridden = typeof fn === "function";
      if (confirmOverridden) confirmImpl.__qwenMockOverride = true;
    },
  });
  Object.defineProperty(win, "prompt", {
    configurable: true,
    enumerable: true,
    get() {
      if (typeof promptImpl === "function" && promptOverridden) {
        promptImpl.__qwenMockOverride = true;
      }
      return promptImpl;
    },
    set(fn) {
      promptImpl = fn;
      promptOverridden = typeof fn === "function";
      if (promptOverridden) promptImpl.__qwenMockOverride = true;
    },
  });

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
  globalThis.HTMLCanvasElement = MockHTMLCanvasElement;
  globalThis.ResizeObserver = class MockResizeObserver {
    constructor(callback) {
      this._callback = callback;
      this._targets = new Set();
      resizeObservers.add(this);
    }
    observe(target) {
      if (target) this._targets.add(target);
    }
    unobserve(target) {
      this._targets.delete(target);
    }
    disconnect() {
      this._targets.clear();
      resizeObservers.delete(this);
    }
    _trigger(entries = null) {
      const list =
        entries ||
        Array.from(this._targets, (target) => ({
          target,
          contentRect: target.getBoundingClientRect(),
        }));
      this._callback?.(list, this);
    }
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
    resizeObservers,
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

export function installWorkbenchElements(env) {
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
    ["toggle-browser-btn", "button", "topbar", { attrs: { "aria-pressed": "false", "aria-controls": "browser-pane" } }],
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
    ["llm-key-remember-row", "label", "llm-key-form", { hidden: true }],
    ["llm-key-remember", "input", "llm-key-remember-row", { type: "checkbox", checked: true }],
    ["llm-key-storage-hint", "p", "llm-key-section"],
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
    ["session-save-status", "div", "sidebar", { hidden: true }],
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
    ["browser-splitter", "div", "browser-pane", { attrs: { role: "separator", tabindex: "0" } }],
    ["browser-pane-status-text", "span", "browser-pane"],
    ["browser-pane-activity", "span", "browser-pane"],
    ["browser-takeover-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-nav-back-btn", "button", "browser-pane", { disabled: true }],
    ["browser-nav-forward-btn", "button", "browser-pane", { disabled: true }],
    ["browser-nav-reload-btn", "button", "browser-pane", { disabled: true }],
    ["browser-paste-btn", "button", "browser-pane", { attrs: { "aria-expanded": "false", "aria-controls": "browser-paste-popover" } }],
    ["browser-copy-remote-btn", "button", "browser-pane", { hidden: true }],
    ["browser-snapshot-btn", "button", "browser-pane"],
    ["browser-scale-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-fullscreen-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-hide-input-btn", "button", "browser-pane", { attrs: { "aria-pressed": "false" } }],
    ["browser-release-focus-btn", "button", "browser-pane"],
    ["browser-close-btn", "button", "browser-pane"],
    ["browser-paste-popover", "div", "browser-pane", { hidden: true }],
    ["browser-paste-input", "textarea", "browser-paste-popover"],
    ["browser-paste-send-btn", "button", "browser-paste-popover"],
    ["browser-paste-clipboard-btn", "button", "browser-paste-popover"],
    ["browser-paste-close-btn", "button", "browser-paste-popover"],
    ["browser-viewport-wrap", "div", "browser-pane"],
    ["browser-canvas", "canvas", "browser-viewport-wrap", { attrs: { tabindex: "0" } }],
    ["browser-offline-overlay", "div", "browser-viewport-wrap"],
    ["browser-offline-title", "strong", "browser-offline-overlay"],
    ["browser-offline-sub", "p", "browser-offline-overlay"],
    ["browser-reconnect-btn", "button", "browser-offline-overlay", { hidden: true }],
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
    ["composer-files", "div", "main-pane", { hidden: true }],
    ["composer-file-list", "div", "composer-files"],
    ["composer-file-note", "div", "composer-files"],
    ["composer-form", "form", "main-pane"],
    ["composer-file-input", "input", "composer-form", { hidden: true }],
    ["composer-attach-btn", "button", "composer-form"],
    ["composer-input", "textarea", "composer-form"],
    ["composer-bypass-btn", "button", "composer-form"],
    ["composer-bypass-text", "span", "composer-bypass-btn"],
    ["composer-new-btn", "button", "composer-form"],
    ["composer-send-btn", "button", "composer-form"],
    ["composer-send-label", "span", "composer-send-btn"],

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
    ["sessions-page-label", "span", "sessions-modal"],
    ["sessions-prev", "button", "sessions-modal", { hidden: true }],
    ["sessions-next", "button", "sessions-modal", { hidden: true }],
    ["sessions-filter", "select", "sessions-modal", { hidden: true }],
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
