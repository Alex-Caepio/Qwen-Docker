import {
  ADVANCED_BOOL_FLAG_KEYS,
  DEFAULT_STATE,
  MAX_LOGS,
  NULLABLE_NUMERIC_FLAG_KEYS,
  normalizeNullableNumber,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { syncDraftFlagsFromState } from "./flags.js";

export const store = {
  state: structuredClone(DEFAULT_STATE),
  draftFlags: structuredClone(DEFAULT_STATE.session.flags),
  providerDrafts: {
    aimlapi: { model: "", base_url: "" },
    openai: { model: "", base_url: "" },
  },
  flagsInitialized: false,
  lastStateSeq: 0,
  lastDeltaSeq: 0,
  lastAssessmentSeq: 0,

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
  logSources: new Set(["all"]),
  initialStateLoaded: false,
  initialModelsLoaded: false,
  authFailed: false,
  activeAssessment: null,
  lastAssessmentEvent: null,
  mobileErrorDismissedKey: "",
  activeLogFilter: "all",
  apparmorBannerDismissed: false,
  lastApparmorBannerKey: null,

  modelsCache: new Map(),
  confirmedBaseUrls: new Set(),
  modelsFetchSeq: 0,
  lastRenderedModelListKey: "",
  lastRenderedMcpToolsKey: "",
  lastRenderedApprovalKey: "",
  llmSetupUserToggled: false,
  mcpToolsUserToggled: false,
  suppressDisclosureSync: false,
  bypassConfirmPending: false,
  bypassConfirmTimerId: null,
  browserPaneOpen: false,
  browserMasked: false,
  browserNativeScale: false,
  browserAutoOpenedKey: "",
  browserUserDismissedKey: "",

  sessionsPage: 0,
  sessionsPageSize: 10,
  sessionsFilter: "recent",
  sessionsSort: "updated",
  sessionsActiveChip: null,
  sessionsMatches: new Set(),
  sessionsSnippets: new Map(),
  sessionsSearching: false,
  sessionsSearchQuery: "",
  sessionsSearchSeq: 0,
  sessionsRenamingId: "",
  sessionsOrganizingId: "",
  sessionsPersistenceEnabled: true,
  sessionsFetchSeq: 0,
  messagesVisibleLimit: 100,
  composerFiles: [],

  toolOpenState: new Map(),
  thinkingOpenState: new Map(),
  renderedMessageCache: new Map(),
  pendingStreamMessageIds: new Set(),
  streamRafId: null,
  pendingStreamForceScroll: false,

  inFlight: {
    start: false,
    stop: false,
    newChat: false,
    cancel: false,
    refresh: false,
    build: false,
    scopeSave: false,
    prompt: false,
    bypass: false,
    models: false,
    llmKey: false,
    browserTakeover: false,
    sessionSave: false,
    sessionLoad: false,
    sessionRename: false,
    sessionOrganize: false,
    sessionDelete: false,
    sessionExport: false,
  },
};

const DEFAULT_CALLBACKS = {
  onRenderAll: () => {},
  onRenderHeader: () => {},
  onRenderHealth: () => {},
  onRenderFlags: () => {},
  onRenderSessionAndBudget: () => {},
  onRenderMcpTools: () => {},
  onRenderScopeCard: () => {},
  onRenderPhaseBanner: () => {},
  onRenderMessages: () => {},
  onRenderApprovalDock: () => {},
  onRenderComposer: () => {},
  onRenderLogsModal: () => {},
  onRenderLogs: () => {},
  onRenderLogsBadge: () => {},
  onRenderSessionsModal: () => {},
  onUpdateTimers: () => {},
  onInitialModels: () => {},
  onCancelStreamFlush: () => {},
  onStreamRecovered: () => {},
  onApprovalChanged: () => {},
  onAssessmentEvent: () => {},
  isLogsModalOpen: () => false,
  isSessionsModalOpen: () => false,
};

const callbacks = { ...DEFAULT_CALLBACKS };

export function registerStateCallbacks(nextCallbacks) {
  Object.assign(callbacks, nextCallbacks);
}

export function resetStateCallbacksForTest() {
  Object.assign(callbacks, DEFAULT_CALLBACKS);
}

export function resetStateStoreForTest() {
  if (store.timerIntervalId) {
    clearInterval(store.timerIntervalId);
    store.timerIntervalId = null;
  }
  store.state = structuredClone(DEFAULT_STATE);
  store.composerFiles = [];
  store.draftFlags = structuredClone(DEFAULT_STATE.session.flags);
  store.providerDrafts = {
    aimlapi: { model: "", base_url: "" },
    openai: { model: "", base_url: "" },
  };
  store.flagsInitialized = false;
  store.lastStateSeq = 0;
  store.lastDeltaSeq = 0;
  store.lastAssessmentSeq = 0;
  store.phaseKey = "";
  store.phaseStartedAt = Date.now();
  store.currentApprovalId = null;
  store.approvalAppearedAt = 0;
  store.approvalSubmittingId = null;
  store.lastPromptSentAt = 0;
  store.unreadLogsCount = 0;
  store.lastSeenLogSeq = 0;
  store.logEpoch = 0;
  store.logSources = new Set(["all"]);
  store.initialStateLoaded = false;
  store.initialModelsLoaded = false;
  store.authFailed = false;
  store.activeAssessment = null;
  store.lastAssessmentEvent = null;
  store.mobileErrorDismissedKey = "";
  store.activeLogFilter = "all";
  store.apparmorBannerDismissed = false;
  store.lastApparmorBannerKey = null;
  store.modelsCache.clear();
  store.confirmedBaseUrls.clear();
  store.modelsFetchSeq = 0;
  store.toolOpenState.clear();
  store.thinkingOpenState.clear();
  store.renderedMessageCache.clear();
  store.pendingStreamMessageIds.clear();
  store.streamRafId = null;
  store.pendingStreamForceScroll = false;
  store.lastRenderedModelListKey = "";
  store.lastRenderedMcpToolsKey = "";
  store.lastRenderedApprovalKey = "";
  store.llmSetupUserToggled = false;
  store.mcpToolsUserToggled = false;
  store.suppressDisclosureSync = false;
  if (store.bypassConfirmTimerId !== null) {
    clearTimeout(store.bypassConfirmTimerId);
    store.bypassConfirmTimerId = null;
  }
  store.bypassConfirmPending = false;
  store.browserPaneOpen = false;
  store.browserMasked = false;
  store.browserNativeScale = false;
  store.browserAutoOpenedKey = "";
  store.browserUserDismissedKey = "";
  store.sessionsPage = 0;
  store.sessionsPageSize = 10;
  store.sessionsFilter = "recent";
  store.sessionsSort = "updated";
  store.sessionsActiveChip = null;
  store.sessionsMatches = new Set();
  store.sessionsSnippets = new Map();
  store.sessionsSearching = false;
  store.sessionsSearchQuery = "";
  store.sessionsSearchSeq = 0;
  store.sessionsRenamingId = "";
  store.sessionsOrganizingId = "";
  store.sessionsPersistenceEnabled = true;
  store.sessionsFetchSeq = 0;
  store.messagesVisibleLimit = 100;
  for (const key of Object.keys(store.inFlight)) {
    store.inFlight[key] = false;
  }
}

export function normalizeHealth(rawHealth) {
  const h = rawHealth && typeof rawHealth === "object" ? rawHealth : {};
  const rawLlm = h.llm && typeof h.llm === "object" ? h.llm : {};
  return {
    llm: {
      ...DEFAULT_STATE.health.llm,
      ...rawLlm,
      api_keys_set: {
        ...DEFAULT_STATE.health.llm.api_keys_set,
        ...(rawLlm.api_keys_set && typeof rawLlm.api_keys_set === "object"
          ? rawLlm.api_keys_set
          : {}),
      },
      key_sources: {
        ...DEFAULT_STATE.health.llm.key_sources,
        ...(rawLlm.key_sources && typeof rawLlm.key_sources === "object"
          ? rawLlm.key_sources
          : {}),
      },
    },
    docker: { ...DEFAULT_STATE.health.docker, ...(h.docker || {}) },
  };
}

export function normalizeSession(rawSessionInput) {
  const rawSession =
    rawSessionInput && typeof rawSessionInput === "object" ? rawSessionInput : {};
  const rawFlags = rawSession.flags || {};
  const parsedBytes = Number(rawSession.history_bytes);
  const parsedLimit = Number(rawSession.history_limit);
  const parsedStep = Number(rawSession.step);
  const parsedMaxSteps = Number(rawSession.max_steps);
  const prov = normalizeProvider(rawFlags.provider);
  const normalizedFlags = {
    ...DEFAULT_STATE.session.flags,
    ...rawFlags,
    provider: prov,
    model: String(rawFlags.model ?? ""),
    base_url: String(rawFlags.base_url ?? ""),
    security: normalizeSecurityMode(rawFlags.security),
    bypass_permissions:
      rawFlags.bypass_permissions === undefined
        ? DEFAULT_STATE.session.flags.bypass_permissions
        : Boolean(rawFlags.bypass_permissions),
  };
  for (const boolKey of ADVANCED_BOOL_FLAG_KEYS) {
    normalizedFlags[boolKey] = Boolean(rawFlags[boolKey]);
  }
  for (const numKey of NULLABLE_NUMERIC_FLAG_KEYS) {
    normalizedFlags[numKey] = normalizeNullableNumber(rawFlags[numKey]);
  }
  const fallbackMaxSteps =
    normalizedFlags.max_steps && normalizedFlags.max_steps > 0
      ? Math.trunc(normalizedFlags.max_steps)
      : DEFAULT_STATE.session.max_steps;
  return {
    ...DEFAULT_STATE.session,
    ...rawSession,
    step:
      Number.isFinite(parsedStep) && parsedStep >= 0
        ? Math.trunc(parsedStep)
        : DEFAULT_STATE.session.step,
    max_steps:
      Number.isFinite(parsedMaxSteps) && parsedMaxSteps > 0
        ? Math.trunc(parsedMaxSteps)
        : fallbackMaxSteps,
    step_limit_reached: Boolean(rawSession.step_limit_reached),
    history_bytes:
      Number.isFinite(parsedBytes) && parsedBytes >= 0
        ? parsedBytes
        : DEFAULT_STATE.session.history_bytes,
    history_limit:
      Number.isFinite(parsedLimit) && parsedLimit > 0
        ? parsedLimit
        : normalizedFlags.history_limit && normalizedFlags.history_limit > 0
          ? Math.trunc(normalizedFlags.history_limit)
          : DEFAULT_STATE.session.history_limit,
    flags: normalizedFlags,
    browser_enabled: Boolean(rawSession.browser_enabled),
    browser_takeover: Boolean(rawSession.browser_takeover),
    active_tool:
      rawSession.active_tool && typeof rawSession.active_tool === "object"
        ? { ...rawSession.active_tool }
        : null,
    tools: Array.isArray(rawSession.tools) ? rawSession.tools : [],
    mcp_servers:
      rawSession.mcp_servers && typeof rawSession.mcp_servers === "object"
        ? rawSession.mcp_servers
        : {},
    active_session_id: String(rawSession.active_session_id ?? ""),
    active_session_title: String(rawSession.active_session_title ?? ""),
  };
}

export function normalizeSessionSummary(rawItem) {
  const item = rawItem && typeof rawItem === "object" ? rawItem : null;
  if (!item || !item.id) return null;
  const id = String(item.id).trim();
  if (!id) return null;
  const parsedMsgCount = Number(item.message_count);
  const parsedUserCount = Number(item.user_message_count);
  const parsedBytes = Number(item.history_bytes);
  const parsedLimit = Number(item.history_limit);
  return {
    id,
    title: String(item.title ?? ""),
    created_at: String(item.created_at ?? ""),
    updated_at: String(item.updated_at ?? ""),
    provider: normalizeProvider(item.provider),
    model: String(item.model ?? ""),
    message_count:
      Number.isFinite(parsedMsgCount) && parsedMsgCount >= 0
        ? Math.trunc(parsedMsgCount)
        : 0,
    user_message_count:
      Number.isFinite(parsedUserCount) && parsedUserCount >= 0
        ? Math.trunc(parsedUserCount)
        : 0,
    history_bytes:
      Number.isFinite(parsedBytes) && parsedBytes >= 0 ? parsedBytes : 0,
    history_limit:
      Number.isFinite(parsedLimit) && parsedLimit > 0
        ? parsedLimit
        : DEFAULT_STATE.session.history_limit,
    preview: String(item.preview ?? ""),
    is_active: Boolean(item.is_active),
    pinned: Boolean(item.pinned),
    archived: Boolean(item.archived),
    tags: String(item.tags ?? ""),
    folder: String(item.folder ?? ""),
  };
}

export function normalizeSessionsList(rawList) {
  if (!Array.isArray(rawList)) return [];
  return rawList.map(normalizeSessionSummary).filter(Boolean);
}

export function normalizeState(raw) {
  const next = raw && typeof raw === "object" ? raw : {};
  const parsedSeq = Number(next.state_seq);
  return {
    state_seq: Number.isFinite(parsedSeq) && parsedSeq >= 0 ? parsedSeq : 0,
    session: normalizeSession(next.session),
    health: normalizeHealth(next.health),
    scope: {
      ...DEFAULT_STATE.scope,
      ...(next.scope || {}),
    },
    messages: Array.isArray(next.messages) ? next.messages : [],
    sessions: normalizeSessionsList(next.sessions),
    pending_approval: next.pending_approval || null,
    logs: Array.isArray(next.logs) ? next.logs.slice(-MAX_LOGS) : [],
  };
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
  const activePhase =
    nextState.session.phase === "streaming" || nextState.session.phase === "thinking";
  for (const prevMsg of activeStreams) {
    const prevId = String(prevMsg.id ?? "");
    const prevContent = String(prevMsg.content ?? "");
    const prevReasoning = String(prevMsg.reasoning ?? "");
    if (!prevContent && !prevReasoning) continue;

    let match = null;
    if (prevId && prevId !== "__stream_active__") {
      match = nextState.messages.find((m) => m && String(m.id ?? "") === prevId);
    } else if (activePhase) {
      for (let i = nextState.messages.length - 1; i >= 0; i -= 1) {
        const candidate = nextState.messages[i];
        if (candidate && candidate.role === "assistant" && candidate.streaming) {
          match = candidate;
          break;
        }
      }
    }

    if (match) {
      if (match.streaming) {
        let updatedMatch = false;
        if (prevContent.length > String(match.content ?? "").length) {
          match.content = prevContent;
          updatedMatch = true;
        }
        if (prevReasoning.length > String(match.reasoning ?? "").length) {
          match.reasoning = prevReasoning;
          updatedMatch = true;
        }
        if (updatedMatch) {
          const mId = String(match.id ?? prevId);
          if (mId) store.pendingStreamMessageIds.add(mId);
          preserved = true;
        }
      }
    } else if (activePhase && nextState.messages.length > 0) {
      nextState.messages.push({ ...prevMsg });
      if (prevId) store.pendingStreamMessageIds.add(prevId);
      preserved = true;
    }
  }
  return preserved;
}

function syncPendingApprovalTracking() {
  const nextPendingId = store.state.pending_approval ? store.state.pending_approval.id : null;
  if (nextPendingId !== store.currentApprovalId) {
    store.currentApprovalId = nextPendingId;
    store.approvalAppearedAt = nextPendingId ? Date.now() : 0;
    store.approvalSubmittingId = null;
    callbacks.onApprovalChanged(nextPendingId);
  }
}

function rebuildLogSourcesFromLogs(logs) {
  const sources = new Set(["all"]);
  for (const entry of logs) {
    if (entry?.source) sources.add(entry.source);
  }
  store.logSources = sources;
}

export function resetChatLocalState() {
  if (store.pendingStreamMessageIds.size) callbacks.onCancelStreamFlush();
  store.composerFiles = [];
  store.toolOpenState.clear();
  store.thinkingOpenState.clear();
  store.renderedMessageCache.clear();
  store.messagesVisibleLimit = 100;
  store.sessionsRenamingId = "";
  store.sessionsOrganizingId = "";
}

export function updateActiveSessionId(id) {
  const previous = store.state.session.active_session_id;
  store.state.session.active_session_id = id;
  if (previous && previous !== id) {
    resetChatLocalState();
    callbacks.onRenderComposer();
  }
}

function applySessionAndApproval(rawSession, rawPendingApproval) {
  const prevFlags = store.state.session.flags;
  const prevPhase = store.state.session.phase;
  const prevStatus = store.state.session.status;
  const prevStepLimitReached = Boolean(store.state.session.step_limit_reached);
  const mergedRawSession =
    rawSession && typeof rawSession === "object" ? { ...rawSession } : {};
  if (!Object.hasOwn(mergedRawSession, "active_session_id")) {
    mergedRawSession.active_session_id = store.state.session.active_session_id || "";
  }
  if (!Object.hasOwn(mergedRawSession, "active_session_title")) {
    mergedRawSession.active_session_title = store.state.session.active_session_title || "";
  }
  const nextSession = normalizeSession(mergedRawSession);
  updateActiveSessionId(nextSession.active_session_id);
  store.state.session = nextSession;
  if (rawPendingApproval !== undefined) {
    store.state.pending_approval = rawPendingApproval || null;
  }
  syncDraftFlagsFromState(prevFlags, nextSession.flags);
  syncPendingApprovalTracking();
  updatePhaseTimerTracking();

  let finalizedStreaming = false;
  if (
    nextSession.status !== "running" ||
    (nextSession.phase !== "streaming" && nextSession.phase !== "thinking")
  ) {
    for (const [index, msg] of store.state.messages.entries()) {
      if (msg?.streaming) {
        // The frame below is cancelled. Invalidate renderMessages' reference cache.
        store.state.messages[index] = { ...msg, streaming: false };
        finalizedStreaming = true;
      }
    }
    if (finalizedStreaming) {
      callbacks.onCancelStreamFlush();
    }
  }
  return { prevPhase, prevStatus, prevStepLimitReached, finalizedStreaming };
}

export function applyReasoningDelta(payload) {
  if (!payload || typeof payload !== "object") return { applied: false };

  const rawSeq = Number(payload.state_seq);
  const hasSeq = Number.isFinite(rawSeq) && rawSeq > 0;
  const knownSeq = Math.max(store.lastStateSeq || 0, store.lastDeltaSeq || 0);
  if (hasSeq) {
    if (knownSeq > 0 && rawSeq <= knownSeq) {
      return { applied: false };
    }
    store.lastDeltaSeq = rawSeq;
  }

  const rawId = payload.id === undefined || payload.id === null ? "" : String(payload.id).trim();
  let msg = null;
  let msgId = rawId;
  if (rawId) {
    msg = store.state.messages.find((m) => m && String(m.id ?? "") === rawId);
  } else {
    for (let i = store.state.messages.length - 1; i >= 0; i -= 1) {
      const candidate = store.state.messages[i];
      if (candidate && candidate.role === "assistant" && candidate.streaming) {
        msg = candidate;
        msgId = String(candidate.id || "__stream_active__");
        break;
      }
    }
    if (!msgId) msgId = "__stream_active__";
  }

  const delta = payload.delta === undefined || payload.delta === null ? "" : String(payload.delta);
  let created = false;
  if (!msg) {
    msg = {
      id: msgId,
      role: "assistant",
      content: "",
      reasoning: "",
      tool_calls: [],
      streaming: true,
      ts: new Date().toISOString(),
    };
    store.state.messages.push(msg);
    created = true;
  }

  msg.role = msg.role || "assistant";
  msg.reasoning = `${msg.reasoning || ""}${delta}`;
  msg.streaming = true;

  const prevPhase = store.state.session.phase;
  if (store.state.session.phase !== "streaming") {
    store.state.session.phase = "thinking";
  }
  const phaseChanged = prevPhase !== store.state.session.phase;

  store.pendingStreamMessageIds.add(msgId);
  if (created) {
    store.pendingStreamForceScroll = true;
  }
  callbacks.onStreamRecovered();
  return { applied: true, msgId, created, phaseChanged };
}

export function applyState(raw, { preventStartingRegression = false, resetSequence = false } = {}) {
  if (
    preventStartingRegression &&
    store.state.session.status === "running" &&
    raw?.session?.status === "starting"
  ) {
    return false;
  }

  const seq = Number(raw?.state_seq);
  if (Number.isFinite(seq) && seq > 0) {
    if (!resetSequence && (seq <= store.lastStateSeq || seq < store.lastDeltaSeq)) {
      return false;
    }
    store.lastStateSeq = seq;
    store.lastDeltaSeq = seq;
  }

  const prevLogs = store.state.logs;
  const prevMessages = store.state.messages;
  const prevFlags = store.state.session.flags;
  const prevSessionId = String(store.state.session?.active_session_id || "");
  const nextState = normalizeState(raw);
  const nextSessionId = String(nextState.session?.active_session_id || "");
  // Assigning an ID on the first save keeps the current draft. An explicit load
  // from an unsaved chat is handled by handleLoadSession once it succeeds.
  const switchedSession = Boolean(prevSessionId && prevSessionId !== nextSessionId);

  if ((prevMessages.length > 0 && nextState.messages.length === 0) || switchedSession) {
    resetChatLocalState();
  }

  const preservedStreams = switchedSession || resetSequence
    ? false
    : preserveActiveStreamDeltas(prevMessages, nextState);
  if (!preservedStreams) {
    callbacks.onCancelStreamFlush();
  }

  store.state = nextState;
  syncDraftFlagsFromState(prevFlags, nextState.session.flags);
  syncPendingApprovalTracking();
  rebuildLogSourcesFromLogs(nextState.logs);

  if (resetSequence || nextState.logs.length < prevLogs.length) {
    store.logEpoch += 1;
  }

  if (!store.initialStateLoaded || resetSequence) {
    store.initialStateLoaded = true;
    let maxSeq = 0;
    for (const l of nextState.logs) {
      const s = Number(l?.seq);
      if (Number.isFinite(s) && s > maxSeq) maxSeq = s;
    }
    if (resetSequence && maxSeq < store.lastSeenLogSeq) store.unreadLogsCount = 0;
    store.lastSeenLogSeq = maxSeq;
  } else {
    const added = countNewLogsSince(prevLogs, nextState.logs);
    if (!callbacks.isLogsModalOpen() && added > 0) {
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

export function applyIncrementalEvent(eventName, raw) {
  if (!raw || typeof raw !== "object") return false;

  if (eventName === "assessment_started") {
    const seq = Number(raw.state_seq);
    if (Number.isFinite(seq) && seq > 0) {
      if (store.lastAssessmentSeq > 0 && seq <= store.lastAssessmentSeq) {
        return false;
      }
      store.lastAssessmentSeq = seq;
    }
    store.activeAssessment = { ...raw };
    store.lastAssessmentEvent = { event: "assessment_started", ...raw };
    callbacks.onAssessmentEvent("assessment_started", raw);
    return true;
  }

  if (eventName === "assessment_progress") {
    const seq = Number(raw.state_seq);
    if (Number.isFinite(seq) && seq > 0) {
      if (store.lastAssessmentSeq > 0 && seq <= store.lastAssessmentSeq) {
        return false;
      }
      store.lastAssessmentSeq = seq;
    }
    if (
      store.activeAssessment?.run_id &&
      raw.run_id &&
      store.activeAssessment.run_id !== raw.run_id
    ) {
      return false;
    }
    store.activeAssessment = {
      ...(store.activeAssessment || {}),
      ...raw,
      progress: {
        completed: Number(raw.completed) || 0,
        total: Number(raw.total) || 0,
        check: typeof raw.check === "string" ? raw.check : "",
        check_status: typeof raw.check_status === "string" ? raw.check_status : "",
        findings_count: Number(raw.findings_count) || 0,
        requests: Number(raw.requests) || 0,
      },
    };
    store.lastAssessmentEvent = { event: "assessment_progress", ...raw };
    callbacks.onAssessmentEvent("assessment_progress", raw);
    return true;
  }

  if (eventName === "assessment_finished") {
    const seq = Number(raw.state_seq);
    if (Number.isFinite(seq) && seq > 0) {
      if (store.lastAssessmentSeq > 0 && seq <= store.lastAssessmentSeq) {
        return false;
      }
      store.lastAssessmentSeq = seq;
    }
    if (
      !raw.run_id ||
      !store.activeAssessment?.run_id ||
      store.activeAssessment.run_id === raw.run_id
    ) {
      store.activeAssessment = null;
    }
    store.lastAssessmentEvent = { event: "assessment_finished", ...raw };
    callbacks.onAssessmentEvent("assessment_finished", raw);
    return true;
  }

  if (!store.initialStateLoaded) return false;

  const seq = Number(raw.state_seq);
  if (Number.isFinite(seq) && seq > 0) {
    if (store.lastStateSeq > 0 && seq <= store.lastStateSeq) {
      return false;
    }
    store.lastStateSeq = seq;
    if (seq > store.lastDeltaSeq) {
      store.lastDeltaSeq = seq;
    }
  }

  if (eventName === "health" && raw.health && typeof raw.health === "object") {
    store.state.health = normalizeHealth(raw.health);
    callbacks.onRenderHealth();
    callbacks.onRenderFlags();
    callbacks.onRenderComposer();
    if (store.state.messages.length === 0) {
      callbacks.onRenderMessages();
    }
    if (callbacks.isLogsModalOpen()) {
      callbacks.onRenderLogsModal();
    }
    return true;
  }

  if (eventName === "scope" && raw.scope && typeof raw.scope === "object") {
    store.state.scope = { ...DEFAULT_STATE.scope, ...raw.scope };
    callbacks.onRenderScopeCard();
    return true;
  }

  if (eventName === "sessions") {
    if (Array.isArray(raw.sessions)) {
      store.state.sessions = normalizeSessionsList(raw.sessions);
    }
    if (typeof raw.active_session_id === "string") {
      updateActiveSessionId(raw.active_session_id);
    }
    if (typeof raw.active_session_title === "string") {
      store.state.session.active_session_title = raw.active_session_title;
    }
    callbacks.onRenderSessionAndBudget();
    if (callbacks.isSessionsModalOpen()) {
      callbacks.onRenderSessionsModal();
    }
    return true;
  }

  if (eventName === "session_status" && raw.session && typeof raw.session === "object") {
    const { prevPhase, prevStatus, prevStepLimitReached, finalizedStreaming } = applySessionAndApproval(
      raw.session,
      "pending_approval" in raw ? raw.pending_approval : undefined
    );
    callbacks.onRenderHeader();
    callbacks.onRenderFlags();
    callbacks.onRenderSessionAndBudget();
    callbacks.onRenderMcpTools();
    callbacks.onRenderScopeCard();
    callbacks.onRenderPhaseBanner();
    callbacks.onRenderApprovalDock();
    callbacks.onRenderComposer();
    if (
      store.state.messages.length === 0 ||
      finalizedStreaming ||
      prevStatus !== store.state.session.status ||
      prevStepLimitReached !== Boolean(store.state.session.step_limit_reached) ||
      ((prevPhase === "streaming" || prevPhase === "thinking") &&
        store.state.session.phase !== "streaming" &&
        store.state.session.phase !== "thinking") ||
      (prevPhase !== store.state.session.phase && store.state.session.phase === "idle")
    ) {
      callbacks.onRenderMessages();
    }
    return true;
  }

  if (eventName === "message") {
    const incoming = raw.message && typeof raw.message === "object" ? raw.message : null;
    if (incoming) {
      const mId =
        incoming.id !== undefined && incoming.id !== null && incoming.id !== ""
          ? String(incoming.id)
          : "";
      let idx = -1;
      if (mId) {
        idx = store.state.messages.findIndex((m) => m && String(m.id ?? "") === mId);
      }
      if (idx === -1 && incoming.role === "assistant") {
        const lastIdx = store.state.messages.length - 1;
        const tail = lastIdx >= 0 ? store.state.messages[lastIdx] : null;
        if (tail && tail.role === "assistant" && tail.streaming && tail.id === "__stream_active__") {
          idx = lastIdx;
          if (mId && mId !== "__stream_active__" && store.thinkingOpenState.has("__stream_active__")) {
            store.thinkingOpenState.set(mId, store.thinkingOpenState.get("__stream_active__"));
            store.thinkingOpenState.delete("__stream_active__");
          }
        }
      }
      if (idx !== -1) {
        store.state.messages[idx] = incoming;
      } else {
        store.state.messages.push(incoming);
      }
      if (!store.state.messages.some((m) => m && m.streaming)) {
        callbacks.onCancelStreamFlush();
      }
    }

    if (raw.session && typeof raw.session === "object") {
      applySessionAndApproval(
        raw.session,
        "pending_approval" in raw ? raw.pending_approval : undefined
      );
      callbacks.onRenderHeader();
      callbacks.onRenderFlags();
      callbacks.onRenderSessionAndBudget();
      callbacks.onRenderMcpTools();
      callbacks.onRenderScopeCard();
      callbacks.onRenderPhaseBanner();
      callbacks.onRenderApprovalDock();
      callbacks.onRenderComposer();
    }
    callbacks.onRenderMessages();
    return true;
  }

  return false;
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
  if (item.source) {
    store.logSources.add(item.source);
  }
  if (store.state.logs.length > MAX_LOGS) {
    store.state.logs = store.state.logs.slice(-MAX_LOGS);
  }

  if (!callbacks.isLogsModalOpen()) {
    store.unreadLogsCount += 1;
    callbacks.onRenderLogsBadge();
  } else {
    callbacks.onRenderLogs(item);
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
