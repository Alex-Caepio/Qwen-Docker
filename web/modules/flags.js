/**
 * Draft flag reconciliation, LLM key metadata, model suggestions, and base_url confirmation helpers.
 */

import {
  LLM_PROVIDER_META,
  normalizeBaseUrlForCompare,
  normalizeProvider,
  normalizeSecurityMode,
} from "./constants.js";
import { store } from "./state.js";

export function computeFlagsDiffState(
  draft = store.draftFlags,
  serverFlags = store.state.session.flags
) {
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

export function syncDraftFlagsFromState(prevFlags, nextFlags) {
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

export function getLlmKeyMeta(llm, provider) {
  const normProv = normalizeProvider(provider);
  const hasPerProviderSources = Boolean(
    llm &&
      llm.key_sources &&
      typeof llm.key_sources === "object" &&
      Object.hasOwn(llm.key_sources, normProv)
  );
  const hasPerProviderSet = Boolean(
    llm &&
      llm.api_keys_set &&
      typeof llm.api_keys_set === "object" &&
      Object.hasOwn(llm.api_keys_set, normProv)
  );
  const activeMatchesProvider =
    !llm ||
    !llm.provider ||
    normalizeProvider(llm.provider) === normProv ||
    (normalizeProvider(llm.provider) === "ollama" && Boolean(llm.api_key_set));

  const rawSource = hasPerProviderSources
    ? String(llm.key_sources[normProv] || "")
    : activeMatchesProvider && llm && typeof llm.key_source === "string"
      ? llm.key_source
      : "";
  const apiKeySet = hasPerProviderSet
    ? Boolean(llm.api_keys_set[normProv])
    : activeMatchesProvider && Boolean(llm && llm.api_key_set);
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
    badgeCls: normProv === "aimlapi" ? "badge badge-amber" : "badge badge-neutral",
    pillCls: normProv === "aimlapi" ? "mini-pill is-warn" : "mini-pill",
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

export function getBaseUrlConfirmationState(provider, baseUrl) {
  const normProv = normalizeProvider(provider);
  const normUrl = normProv === "ollama" ? "" : normalizeBaseUrlForCompare(baseUrl);
  const cacheKey = `${normProv}|${normUrl}`;
  if (!normUrl) {
    return {
      cacheKey,
      normUrl,
      serverUrl: "",
      isDefaultUrl: false,
      isServerUrl: false,
      isCustomUrl: false,
      isConfirmed: true,
    };
  }
  const meta = LLM_PROVIDER_META[normProv] || LLM_PROVIDER_META.ollama;
  const defaultUrl = normalizeBaseUrlForCompare(meta.defaultBaseUrl);
  const sf = store.state.session.flags;
  const serverUrl =
    normalizeProvider(sf.provider) === normProv
      ? normalizeBaseUrlForCompare(sf.base_url)
      : "";
  const isDefaultUrl = normUrl === defaultUrl;
  const isServerUrl = normUrl === serverUrl;
  const isCustomUrl = !isDefaultUrl && !isServerUrl;
  const isConfirmed = !isCustomUrl || store.confirmedBaseUrls.has(cacheKey);
  return {
    cacheKey,
    normUrl,
    serverUrl,
    isDefaultUrl,
    isServerUrl,
    isCustomUrl,
    isConfirmed,
  };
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
    error: cached && typeof cached.error === "string" ? cached.error : "",
  };
}
