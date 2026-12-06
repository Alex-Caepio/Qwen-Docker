import {
  DEFAULT_STATE,
  LLM_PROVIDER_META,
  MAX_LOGS,
  normalizeBaseUrlForCompare,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { els } from "./dom.js";

export const store = {
  state: structuredClone(DEFAULT_STATE),
  draftFlags: structuredClone(DEFAULT_STATE.session.flags),
  providerDrafts: {
    ollama: { model: "", base_url: "" },
    aimlapi: { model: "", base_url: "" },
    openai: { model: "", base_url: "" },
  },
  flagsInitialized: false,
  lastStateSeq: 0,

  phaseKey: "",
  phaseStartedAt: Date.now(),
  timerIntervalId: null,

  currentApprovalId: null,
  approvalAppearedAt: 0,
  approvalSubmittingId: null,
  lastPromptSentAt: 0,

  unreadLogsCount: 0,
  lastSeenLogSeq: 0,
  logEpoch: 0,
  initialStateLoaded: false,
  initialModelsLoaded: false,
  activeLogFilter: "all",
  apparmorBannerDismissed: false,
  lastApparmorBannerKey: null,

  modelsCache: new Map(),
  modelsFetchSeq: 0,
  lastRenderedModelListKey: "",
  lastRenderedMcpToolsKey: "",

  toolOpenState: new Map(),
  renderedMessageCache: new Map(),
  pendingStreamMessageIds: new Set(),
  streamRafId: null,
  pendingStreamForceScroll: false,

  inFlight: {
    start: false,
    stop: false,
    newChat: false,
    refresh: false,
    build: false,
    scopeSave: false,
    prompt: false,
    caidoStart: false,
    caidoStop: false,
    bypass: false,
    models: false,
    llmKey: false,
  },
};

const callbacks = {
  onRenderAll: () => {},
  onRenderLogs: () => {},
  onRenderCaidoLogs: () => {},
  onRenderLogsBadge: () => {},
  onUpdateTimers: () => {},
  onInitialModels: () => {},
  onCancelStreamFlush: () => {},
  onStreamRecovered: () => {},
};

export function registerStateCallbacks(nextCallbacks) {
  Object.assign(callbacks, nextCallbacks);
}

export function resetStateStoreForTest() {
  store.state = structuredClone(DEFAULT_STATE);
  store.draftFlags = structuredClone(DEFAULT_STATE.session.flags);
  store.providerDrafts = {
    ollama: { model: "", base_url: "" },
    aimlapi: { model: "", base_url: "" },
    openai: { model: "", base_url: "" },
  };
  store.flagsInitialized = false;
  store.lastStateSeq = 0;
  store.unreadLogsCount = 0;
  store.lastSeenLogSeq = 0;
  store.logEpoch = 0;
  store.initialStateLoaded = false;
  store.initialModelsLoaded = false;
  store.modelsCache.clear();
  store.toolOpenState.clear();
  store.renderedMessageCache.clear();
  store.pendingStreamMessageIds.clear();
  store.lastRenderedModelListKey = "";
  store.lastRenderedMcpToolsKey = "";
}

export function normalizeHealth(rawHealth) {
  const h = rawHealth && typeof rawHealth === "object" ? rawHealth : {};
  const hasLlm = h.llm && typeof h.llm === "object";
  return {
    ollama: { ...DEFAULT_STATE.health.ollama, ...(h.ollama || {}) },
    llm: hasLlm ? { ...DEFAULT_STATE.health.llm, ...h.llm } : null,
    caido: { ...DEFAULT_STATE.health.caido, ...(h.caido || {}) },
    docker: { ...DEFAULT_STATE.health.docker, ...(h.docker || {}) },
  };
}

export function normalizeState(raw) {
  const next = raw && typeof raw === "object" ? raw : {};
  const rawSession = next.session && typeof next.session === "object" ? next.session : {};
  const rawFlags = rawSession.flags || {};
  const parsedBytes = Number(rawSession.history_bytes);
  const parsedLimit = Number(rawSession.history_limit);
  const parsedSeq = Number(next.state_seq);
  const prov = normalizeProvider(rawFlags.provider);
  return {
    state_seq: Number.isFinite(parsedSeq) && parsedSeq >= 0 ? parsedSeq : 0,
    session: {
      ...DEFAULT_STATE.session,
      ...rawSession,
      history_bytes:
        Number.isFinite(parsedBytes) && parsedBytes >= 0
          ? parsedBytes
          : DEFAULT_STATE.session.history_bytes,
      history_limit:
        Number.isFinite(parsedLimit) && parsedLimit > 0
          ? parsedLimit
          : DEFAULT_STATE.session.history_limit,
      flags: {
        ...DEFAULT_STATE.session.flags,
        ...rawFlags,
        provider: prov,
        model: String(rawFlags.model ?? ""),
        base_url: prov === "ollama" ? "" : String(rawFlags.base_url ?? ""),
        security: normalizeSecurityMode(rawFlags.security),
        bypass_permissions:
          rawFlags.bypass_permissions === undefined
            ? DEFAULT_STATE.session.flags.bypass_permissions
            : Boolean(rawFlags.bypass_permissions),
      },
      tools: Array.isArray(rawSession.tools) ? rawSession.tools : [],
      mcp_servers:
        rawSession.mcp_servers && typeof rawSession.mcp_servers === "object"
          ? rawSession.mcp_servers
          : {},
    },
    health: normalizeHealth(next.health),
    scope: {
      ...DEFAULT_STATE.scope,
      ...(next.scope || {}),
    },
    messages: Array.isArray(next.messages) ? next.messages : [],
    pending_approval: next.pending_approval || null,
    caido_login: {
      ...DEFAULT_STATE.caido_login,
      ...(next.caido_login || {}),
    },
    logs: Array.isArray(next.logs) ? next.logs.slice(-MAX_LOGS) : [],
  };
}

export function computeFlagsDiffState(draft = store.draftFlags, serverFlags = store.state.session.flags) {
  const provider = normalizeProvider(draft.provider);
  const sfProvider = normalizeProvider(serverFlags.provider);
  const modelVal = String(draft.model || "").trim();
  const sfModelVal = String(serverFlags.model || "").trim();
  const draftBaseUrl = provider === "ollama" ? "" : normalizeBaseUrlForCompare(draft.base_url);
  const sfBaseUrl = sfProvider === "ollama" ? "" : normalizeBaseUrlForCompare(serverFlags.base_url);
  const securityMode = normalizeSecurityMode(draft.security);
  const sfSecurityMode = normalizeSecurityMode(serverFlags.security);

  const isLlmDiff =
    provider !== sfProvider ||
    modelVal !== sfModelVal ||
    draftBaseUrl !== sfBaseUrl;

  const isContainerDiff =
    Boolean(draft.caido) !== Boolean(serverFlags.caido) ||
    Boolean(draft.network) !== Boolean(serverFlags.network) ||
    Boolean(draft.proxy) !== Boolean(serverFlags.proxy) ||
    Boolean(draft.login) !== Boolean(serverFlags.login) ||
    securityMode !== sfSecurityMode;

  return {
    isLlmDiff,
    isContainerDiff,
    isDiff: isLlmDiff || isContainerDiff,
  };
}

export function canTriggerNewChat(curState = store.state) {
  const st = curState.session.status;
  const isRunning = st === "running";
  return (
    ((isRunning && curState.session.phase === "idle" && !curState.pending_approval) ||
      (!isRunning && st !== "starting" && curState.messages.length > 0)) &&
    !store.inFlight.newChat
  );
}

function logFingerprint(entry) {
  return `${entry?.ts || ""}\u0000${entry?.source || ""}\u0000${entry?.text || ""}`;
}

function countNewLogsSince(prevLogs, nextLogs) {
  if (!nextLogs.length) return 0;
  const hasSeq = nextLogs.some((l) => Number.isFinite(Number(l?.seq)) && Number(l.seq) > 0);
  if (hasSeq) {
    let added = 0;
    let maxSeq = store.lastSeenLogSeq;
    for (const l of nextLogs) {
      const s = Number(l?.seq);
      if (Number.isFinite(s) && s > store.lastSeenLogSeq) {
        added += 1;
        if (s > maxSeq) maxSeq = s;
      }
    }
    store.lastSeenLogSeq = maxSeq;
    return added;
  }

  if (!prevLogs.length) return nextLogs.length;
  const maxOverlap = Math.min(prevLogs.length, nextLogs.length);
  for (let overlap = maxOverlap; overlap >= 1; overlap -= 1) {
    let matched = true;
    for (let k = 0; k < overlap; k += 1) {
      if (
        logFingerprint(prevLogs[prevLogs.length - overlap + k]) !==
        logFingerprint(nextLogs[k])
      ) {
        matched = false;
        break;
      }
    }
    if (matched) {
      return nextLogs.length - overlap;
    }
  }
  return nextLogs.length;
}

function preserveActiveStreamDeltas(prevMessages, nextState) {
  if (nextState.session.status !== "running") return false;
  const activeStreams = prevMessages.filter((m) => m && m.streaming);
  if (!activeStreams.length) return false;

  let preserved = false;
  for (const prevMsg of activeStreams) {
    const prevId = String(prevMsg.id ?? "");
    const prevContent = String(prevMsg.content ?? "");
    if (!prevContent) continue;

    let match = null;
    if (prevId && prevId !== "__stream_active__") {
      match = nextState.messages.find((m) => m && String(m.id ?? "") === prevId);
    } else if (nextState.session.phase === "streaming") {
      for (let i = nextState.messages.length - 1; i >= 0; i -= 1) {
        const candidate = nextState.messages[i];
        if (candidate && candidate.role === "assistant" && candidate.streaming) {
          match = candidate;
          break;
        }
      }
    }

    if (match) {
      if (match.streaming && prevContent.length > String(match.content ?? "").length) {
        match.content = prevContent;
        const mId = String(match.id ?? prevId);
        if (mId) store.pendingStreamMessageIds.add(mId);
        preserved = true;
      }
    } else if (nextState.session.phase === "streaming" && nextState.messages.length > 0) {
      nextState.messages.push({ ...prevMsg });
      if (prevId) store.pendingStreamMessageIds.add(prevId);
      preserved = true;
    }
  }
  return preserved;
}

function syncDraftFlagsFromState(prevFlags, nextFlags) {
  if (!store.flagsInitialized) {
    store.draftFlags = { ...nextFlags };
    const p = normalizeProvider(nextFlags.provider);
    store.providerDrafts[p] = {
      model: String(nextFlags.model ?? ""),
      base_url: p === "ollama" ? "" : String(nextFlags.base_url ?? ""),
    };
    store.flagsInitialized = true;
    return;
  }

  const prevProv = normalizeProvider(prevFlags.provider);
  const nextProv = normalizeProvider(nextFlags.provider);
  const draftProv = normalizeProvider(store.draftFlags.provider);

  if (draftProv === prevProv) {
    store.draftFlags.provider = nextProv;
  }
  if (String(store.draftFlags.model || "").trim() === String(prevFlags.model || "").trim()) {
    if (draftProv === prevProv) {
      store.draftFlags.model = String(nextFlags.model ?? "");
    }
  }
  const prevBase = prevProv === "ollama" ? "" : normalizeBaseUrlForCompare(prevFlags.base_url);
  const draftBase = draftProv === "ollama" ? "" : normalizeBaseUrlForCompare(store.draftFlags.base_url);
  if (draftBase === prevBase && draftProv === prevProv) {
    store.draftFlags.base_url = nextProv === "ollama" ? "" : String(nextFlags.base_url ?? "");
  }

  for (const boolKey of ["caido", "network", "proxy", "login"]) {
    if (Boolean(store.draftFlags[boolKey]) === Boolean(prevFlags[boolKey])) {
      store.draftFlags[boolKey] = Boolean(nextFlags[boolKey]);
    }
  }
  if (normalizeSecurityMode(store.draftFlags.security) === normalizeSecurityMode(prevFlags.security)) {
    store.draftFlags.security = normalizeSecurityMode(nextFlags.security);
  }

  if (!store.inFlight.bypass) {
    store.draftFlags.bypass_permissions = Boolean(nextFlags.bypass_permissions);
  }

  // Keep per-provider draft cache aligned for non-dirty server provider fields
  if (draftProv === nextProv) {
    store.providerDrafts[nextProv] = {
      model: String(store.draftFlags.model ?? ""),
      base_url: nextProv === "ollama" ? "" : String(store.draftFlags.base_url ?? ""),
    };
  }
}

export function reconcileSubmittedFlags(submittedFlags) {
  const sf = store.state.session.flags;
  const subProv = normalizeProvider(submittedFlags.provider);
  const curProv = normalizeProvider(store.draftFlags.provider);

  if (curProv === subProv) {
    if (String(store.draftFlags.model || "").trim() === String(submittedFlags.model || "").trim()) {
      store.draftFlags.model = String(sf.model ?? "");
    }
    const subUrl = subProv === "ollama" ? "" : normalizeBaseUrlForCompare(submittedFlags.base_url);
    const curUrl = curProv === "ollama" ? "" : normalizeBaseUrlForCompare(store.draftFlags.base_url);
    if (curUrl === subUrl) {
      store.draftFlags.base_url = subProv === "ollama" ? "" : String(sf.base_url ?? "");
    }
    store.providerDrafts[subProv] = {
      model: String(store.draftFlags.model ?? ""),
      base_url: subProv === "ollama" ? "" : String(store.draftFlags.base_url ?? ""),
    };
  }

  for (const boolKey of ["caido", "network", "proxy", "login"]) {
    if (Boolean(store.draftFlags[boolKey]) === Boolean(submittedFlags[boolKey])) {
      store.draftFlags[boolKey] = Boolean(sf[boolKey]);
    }
  }
  if (normalizeSecurityMode(store.draftFlags.security) === normalizeSecurityMode(submittedFlags.security)) {
    store.draftFlags.security = normalizeSecurityMode(sf.security);
  }
}

export function applyState(raw, { preventStartingRegression = false } = {}) {
  const seq = Number(raw?.state_seq);
  if (Number.isFinite(seq) && seq > 0) {
    if (store.lastStateSeq > 0 && seq <= store.lastStateSeq) {
      return false;
    }
    store.lastStateSeq = seq;
  }

  if (
    preventStartingRegression &&
    store.state.session.status === "running" &&
    raw?.session?.status === "starting"
  ) {
    return false;
  }

  const prevLogs = store.state.logs;
  const prevMessages = store.state.messages;
  const prevFlags = store.state.session.flags;
  const nextState = normalizeState(raw);

  if (prevMessages.length > 0 && nextState.messages.length === 0) {
    store.toolOpenState.clear();
  }

  const preservedStreams = preserveActiveStreamDeltas(prevMessages, nextState);
  if (!preservedStreams) {
    callbacks.onCancelStreamFlush();
  }

  store.state = nextState;
  syncDraftFlagsFromState(prevFlags, nextState.session.flags);

  const nextPendingId = store.state.pending_approval ? store.state.pending_approval.id : null;
  if (nextPendingId !== store.currentApprovalId) {
    store.currentApprovalId = nextPendingId;
    store.approvalAppearedAt = nextPendingId ? Date.now() : 0;
    store.approvalSubmittingId = null;
    if (els.approvalJsonDetails) {
      els.approvalJsonDetails.open = false;
    }
  }

  if (nextState.logs.length < prevLogs.length) {
    store.logEpoch += 1;
  }

  if (!store.initialStateLoaded) {
    store.initialStateLoaded = true;
    let maxSeq = 0;
    for (const l of nextState.logs) {
      const s = Number(l?.seq);
      if (Number.isFinite(s) && s > maxSeq) maxSeq = s;
    }
    store.lastSeenLogSeq = maxSeq;
  } else {
    const added = countNewLogsSince(prevLogs, nextState.logs);
    if ((!els.logsModal || els.logsModal.hidden) && added > 0) {
      store.unreadLogsCount += added;
    }
  }

  updatePhaseTimerTracking();
  callbacks.onRenderAll();
  if (preservedStreams) {
    callbacks.onStreamRecovered();
  }

  if (!store.initialModelsLoaded) {
    store.initialModelsLoaded = true;
    callbacks.onInitialModels();
  }
  return true;
}

export function appendLog(entry) {
  if (!entry || typeof entry !== "object") return;
  const rawSeq = Number(entry.seq);
  const hasSeq = Number.isFinite(rawSeq) && rawSeq > 0;
  if (hasSeq && rawSeq <= store.lastSeenLogSeq) {
    return;
  }
  if (hasSeq) {
    store.lastSeenLogSeq = rawSeq;
  }

  const item = {
    seq: hasSeq ? rawSeq : undefined,
    ts: entry.ts || new Date().toISOString(),
    source: entry.source || "server",
    text: entry.text ?? "",
  };
  store.state.logs.push(item);
  if (store.state.logs.length > MAX_LOGS) {
    store.state.logs = store.state.logs.slice(-MAX_LOGS);
  }

  const logsHidden = !els.logsModal || els.logsModal.hidden;
  if (logsHidden) {
    store.unreadLogsCount += 1;
    callbacks.onRenderLogsBadge();
  } else {
    callbacks.onRenderLogs(item);
  }
  if (els.caidoLoginModal && !els.caidoLoginModal.hidden) {
    const src = String(item.source || "").toLowerCase();
    if (src.includes("caido")) {
      callbacks.onRenderCaidoLogs(item);
    }
  }
}

export function updatePhaseTimerTracking() {
  const st = store.state.session.status;
  const ph = store.state.session.phase;
  const active = st === "starting" || (st === "running" && ph !== "idle");
  const nextKey = active ? `${st}:${ph}` : "";

  if (nextKey !== store.phaseKey) {
    store.phaseKey = nextKey;
    store.phaseStartedAt = Date.now();
  }

  if (active && !store.timerIntervalId) {
    store.timerIntervalId = setInterval(() => callbacks.onUpdateTimers(), 500);
  } else if (!active && store.timerIntervalId) {
    clearInterval(store.timerIntervalId);
    store.timerIntervalId = null;
  }
}

export function getLlmKeyMeta(llm, provider) {
  const rawSource = llm && typeof llm.key_source === "string" ? llm.key_source : "";
  const apiKeySet = Boolean(llm && llm.api_key_set);
  const keySource =
    rawSource === "session" || rawSource === "env" || rawSource === "none"
      ? rawSource
      : apiKeySet
        ? "env"
        : "none";
  const isSet = keySource === "session" || keySource === "env" || apiKeySet;

  if (keySource === "session") {
    return {
      keySource: "session",
      isSet: true,
      label: "Ключ: в памяти",
      badgeCls: "badge badge-ok",
      pillCls: "mini-pill is-ok",
    };
  }
  if (keySource === "env" || isSet) {
    return {
      keySource: "env",
      isSet: true,
      label: "Ключ: из env",
      badgeCls: "badge badge-cyan",
      pillCls: "mini-pill is-ok",
    };
  }
  return {
    keySource: "none",
    isSet: false,
    label: "Ключ: не задан",
    badgeCls: provider === "aimlapi" ? "badge badge-amber" : "badge badge-neutral",
    pillCls: provider === "aimlapi" ? "mini-pill is-warn" : "mini-pill",
  };
}

export function dedupeModelList(rawModels) {
  if (!Array.isArray(rawModels)) return [];
  const out = [];
  const seen = new Set();
  for (const item of rawModels) {
    const m = String(item || "").trim();
    if (m && !seen.has(m)) {
      seen.add(m);
      out.push(m);
    }
  }
  return out;
}

export function clearCloudModelsCache() {
  for (const key of Array.from(store.modelsCache.keys())) {
    if (key.startsWith("aimlapi|") || key.startsWith("openai|")) {
      store.modelsCache.delete(key);
    }
  }
  store.lastRenderedModelListKey = "";
}

export function getModelOptionsFor(provider, baseUrl) {
  const normProv = normalizeProvider(provider);
  const meta = LLM_PROVIDER_META[normProv] || LLM_PROVIDER_META.ollama;
  const cleanUrl = normProv === "ollama" ? "" : normalizeBaseUrlForCompare(baseUrl);
  const cacheKey = `${normProv}|${cleanUrl}`;
  const cached = store.modelsCache.get(cacheKey);
  const list = [];
  const seen = new Set();

  const addItem = (val) => {
    const s = String(val || "").trim();
    if (!s || seen.has(s)) return;
    seen.add(s);
    list.push(s);
  };

  if (cached && Array.isArray(cached.models)) {
    if (cached.models.length > 0) {
      cached.models.forEach(addItem);
    } else if (!cached.ok) {
      meta.suggestedModels.forEach(addItem);
    }
  } else {
    meta.suggestedModels.forEach(addItem);
  }

  if (normProv === "ollama" && (!cached || !cached.ok || cached.models.length > 0)) {
    addItem(store.state.health.ollama?.model);
  }

  return {
    models: list,
    fromServer: Boolean(cached && cached.ok),
    serverCount: cached && Array.isArray(cached.models) ? cached.models.length : 0,
  };
}

export function isApparmorMissing(docker = store.state.health.docker) {
  return Boolean(
    docker &&
      docker.ok &&
      docker.image_exists &&
      docker.apparmor_enabled !== false &&
      !docker.apparmor_loaded
  );
}

export function getApparmorBannerState() {
  const docker = store.state.health.docker || {};
  const dockerReady = Boolean(docker.ok && docker.image_exists);
  const apparmorEnabled = docker.apparmor_enabled !== false;
  const apparmorLoaded = apparmorEnabled && Boolean(docker.apparmor_loaded);
  const restrictUserns = Boolean(docker.apparmor_restrict_userns);
  const usernsDisabled = Boolean(docker.unprivileged_userns_disabled);
  const securityMode = normalizeSecurityMode(store.draftFlags.security);
  const stateTag = `${apparmorEnabled}:${apparmorLoaded}:${restrictUserns}:${usernsDisabled}:${securityMode}`;

  if (!dockerReady) {
    return { visible: false, variant: "none", securityMode, apparmorLoaded, stateTag };
  }
  if (usernsDisabled) {
    return {
      visible: true,
      variant: "warn",
      securityMode,
      apparmorLoaded,
      stateTag,
      showCmd: false,
      showRecheck: true,
      showSwitchUnconfined: false,
      title:
        "В ядре хоста отключены unprivileged user namespaces (kernel.unprivileged_userns_clone=0) — встроенный sandbox Chromium не запустится.",
    };
  }
  if (!apparmorEnabled) {
    if (securityMode === "apparmor") {
      return {
        visible: true,
        variant: "warn",
        securityMode,
        apparmorLoaded,
        stateTag,
        showCmd: false,
        showRecheck: false,
        showSwitchUnconfined: true,
        title:
          "На этом хосте AppArmor не активен (например, Fedora/RHEL/Arch). Выбранный режим apparmor может не запуститься — переключитесь на auto или unconfined.",
      };
    }
    if (securityMode === "seccomp") {
      return {
        visible: true,
        variant: "warn",
        securityMode,
        apparmorLoaded,
        stateTag,
        showCmd: false,
        showRecheck: false,
        showSwitchUnconfined: true,
        title:
          "Выбран строгий seccomp.json — он блокирует Chromium sandbox в контейнере. Переключитесь на auto или unconfined (browser-seccomp).",
      };
    }
    return { visible: false, variant: "none", securityMode, apparmorLoaded, stateTag };
  }
  if (securityMode === "unconfined") {
    if (restrictUserns && !apparmorLoaded) {
      return {
        visible: true,
        variant: "warn",
        securityMode,
        apparmorLoaded,
        stateTag,
        showCmd: true,
        showRecheck: true,
        showSwitchUnconfined: false,
        title:
          "Ядро ограничивает userns через AppArmor (apparmor_restrict_unprivileged_userns=1) — для песочницы Chromium загрузите профиль qwen-browser:",
      };
    }
    return { visible: false, variant: "none", securityMode, apparmorLoaded, stateTag };
  }
  if (securityMode === "auto") {
    if (apparmorLoaded) {
      return { visible: false, variant: "none", securityMode, apparmorLoaded, stateTag };
    }
    if (restrictUserns) {
      return {
        visible: true,
        variant: "warn",
        securityMode,
        apparmorLoaded,
        stateTag,
        showCmd: true,
        showRecheck: true,
        showSwitchUnconfined: false,
        title:
          "Ядро ограничивает userns (apparmor_restrict_unprivileged_userns=1) — в отличие от систем без этого ограничения, для Chromium sandbox требуется загрузить профиль AppArmor:",
      };
    }
    return {
      visible: true,
      variant: "info",
      securityMode,
      apparmorLoaded,
      stateTag,
      showCmd: true,
      showRecheck: true,
      showSwitchUnconfined: false,
      title:
        "Профиль AppArmor qwen-browser не загружен — используется режим без sudo (browser-seccomp). При желании усилить изоляцию:",
    };
  }
  if (securityMode === "apparmor") {
    if (apparmorLoaded) {
      return { visible: false, variant: "none", securityMode, apparmorLoaded, stateTag };
    }
    return {
      visible: true,
      variant: "warn",
      securityMode,
      apparmorLoaded,
      stateTag,
      showCmd: true,
      showRecheck: true,
      showSwitchUnconfined: !restrictUserns,
      title: restrictUserns
        ? "Выбран режим apparmor, но профиль qwen-browser не загружен — браузер Playwright в контейнере не запустится. Загрузите профиль на хосте:"
        : "Выбран режим apparmor, но профиль qwen-browser не загружен — браузер Playwright в контейнере не запустится (блокируется Chromium sandbox). Загрузите профиль или переключитесь на unconfined:",
    };
  }
  return {
    visible: true,
    variant: "warn",
    securityMode,
    apparmorLoaded,
    stateTag,
    showCmd: !apparmorLoaded,
    showRecheck: !apparmorLoaded,
    showSwitchUnconfined: !restrictUserns,
    title: apparmorLoaded
      ? "Выбран строгий seccomp.json — он блокирует Chromium sandbox в контейнере. Переключитесь на auto или unconfined."
      : "Выбран строгий seccomp.json — он блокирует Chromium sandbox в контейнере. Переключитесь на unconfined (без sudo) или загрузите AppArmor:",
  };
}

export function getSecurityHint(securityMode, dockerHealth) {
  const mode = normalizeSecurityMode(securityMode);
  const apparmorEnabled = !dockerHealth || dockerHealth.apparmor_enabled !== false;
  const apparmorLoaded = apparmorEnabled && Boolean(dockerHealth && dockerHealth.apparmor_loaded);
  const restrictUserns = Boolean(dockerHealth && dockerHealth.apparmor_restrict_userns);
  const usernsDisabled = Boolean(dockerHealth && dockerHealth.unprivileged_userns_disabled);
  const dockerReady = Boolean(dockerHealth && dockerHealth.ok && dockerHealth.image_exists);

  if (usernsDisabled) {
    return {
      text: "unprivileged userns отключён в ядре (Chromium sandbox не запустится)",
      cls: "is-warn",
    };
  }
  if (mode === "auto") {
    if (apparmorLoaded) {
      return { text: "активен AppArmor (qwen-browser + browser-seccomp)", cls: "is-ok" };
    }
    if (dockerReady && !apparmorEnabled) {
      return { text: "AppArmor на хосте не активен — используется browser-seccomp", cls: "is-info" };
    }
    if (dockerReady && restrictUserns) {
      return { text: "ядро ограничивает userns — загрузите профиль qwen-browser", cls: "is-warn" };
    }
    if (dockerReady) {
      return { text: "активен browser-seccomp без sudo (AppArmor unconfined)", cls: "is-info" };
    }
    return { text: "автовыбор (AppArmor / browser-seccomp)", cls: "" };
  }
  if (mode === "unconfined") {
    if (!apparmorEnabled) {
      return { text: "browser-seccomp (AppArmor на хосте не активен)", cls: "is-info" };
    }
    if (restrictUserns && !apparmorLoaded) {
      return { text: "browser-seccomp (на этом ядре userns может требовать qwen-browser)", cls: "is-warn" };
    }
    return { text: "browser-seccomp без sudo (AppArmor unconfined)", cls: "is-info" };
  }
  if (mode === "seccomp") {
    return { text: "строгий seccomp.json (блокирует Chromium sandbox)", cls: "is-warn" };
  }
  if (!apparmorEnabled) {
    return { text: "профиль AppArmor (AppArmor на хосте не активен)", cls: "is-warn" };
  }
  return { text: "профиль AppArmor qwen-browser", cls: apparmorLoaded ? "is-ok" : "is-warn" };
}
