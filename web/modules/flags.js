/**
 * Draft flag reconciliation, LLM key metadata, model suggestions, and base_url confirmation helpers.
 */

import {
  ADVANCED_BOOL_FLAG_KEYS,
  LLM_PROVIDER_META,
  NULLABLE_NUMERIC_FLAG_KEYS,
  normalizeBaseUrlForCompare,
  normalizeNullableNumber,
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
  const draftBaseUrl = normalizeBaseUrlForCompare(draft.base_url);
  const sfBaseUrl = normalizeBaseUrlForCompare(serverFlags.base_url);
  const securityMode = normalizeSecurityMode(draft.security);
  const sfSecurityMode = normalizeSecurityMode(serverFlags.security);

  const isLlmDiff =
    provider !== sfProvider ||
    modelVal !== sfModelVal ||
    draftBaseUrl !== sfBaseUrl ||
    NULLABLE_NUMERIC_FLAG_KEYS.some(
      (k) => normalizeNullableNumber(draft[k]) !== normalizeNullableNumber(serverFlags[k])
    );

  const isContainerDiff =
    Boolean(draft.network) !== Boolean(serverFlags.network) ||
    Boolean(draft.login) !== Boolean(serverFlags.login) ||
    securityMode !== sfSecurityMode ||
    ADVANCED_BOOL_FLAG_KEYS.some((k) => Boolean(draft[k]) !== Boolean(serverFlags[k]));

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
    !store.inFlight.newChat && !store.inFlight.prompt && !curState.session.attachment_busy
  );
}

export function syncDraftFlagsFromState(prevFlags, nextFlags) {
  if (!store.flagsInitialized) {
    const normalized = { ...nextFlags };
    for (const boolKey of ["network", "login", ...ADVANCED_BOOL_FLAG_KEYS]) {
      normalized[boolKey] = Boolean(nextFlags[boolKey]);
    }
    for (const numKey of NULLABLE_NUMERIC_FLAG_KEYS) {
      normalized[numKey] = normalizeNullableNumber(nextFlags[numKey]);
    }
    store.draftFlags = normalized;
    const p = normalizeProvider(nextFlags.provider);
    store.providerDrafts[p] = {
      model: String(nextFlags.model ?? ""),
      base_url: String(nextFlags.base_url ?? ""),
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
  const prevBase = normalizeBaseUrlForCompare(prevFlags.base_url);
  const draftBase = normalizeBaseUrlForCompare(store.draftFlags.base_url);
  if (draftBase === prevBase && draftProv === prevProv) {
    store.draftFlags.base_url = String(nextFlags.base_url ?? "");
  }

  for (const boolKey of ["network", "login", ...ADVANCED_BOOL_FLAG_KEYS]) {
    if (Boolean(store.draftFlags[boolKey]) === Boolean(prevFlags[boolKey])) {
      store.draftFlags[boolKey] = Boolean(nextFlags[boolKey]);
    }
  }
  for (const numKey of NULLABLE_NUMERIC_FLAG_KEYS) {
    if (
      normalizeNullableNumber(store.draftFlags[numKey]) ===
      normalizeNullableNumber(prevFlags[numKey])
    ) {
      store.draftFlags[numKey] = normalizeNullableNumber(nextFlags[numKey]);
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
      base_url: String(store.draftFlags.base_url ?? ""),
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
    const subUrl = normalizeBaseUrlForCompare(submittedFlags.base_url);
    const curUrl = normalizeBaseUrlForCompare(store.draftFlags.base_url);
    if (curUrl === subUrl) {
      store.draftFlags.base_url = String(sf.base_url ?? "");
    }
    store.providerDrafts[subProv] = {
      model: String(store.draftFlags.model ?? ""),
      base_url: String(store.draftFlags.base_url ?? ""),
    };
  }

  for (const boolKey of ["network", "login", ...ADVANCED_BOOL_FLAG_KEYS]) {
    if (Boolean(store.draftFlags[boolKey]) === Boolean(submittedFlags[boolKey])) {
      store.draftFlags[boolKey] = Boolean(sf[boolKey]);
    }
  }
  for (const numKey of NULLABLE_NUMERIC_FLAG_KEYS) {
    if (
      normalizeNullableNumber(store.draftFlags[numKey]) ===
      normalizeNullableNumber(submittedFlags[numKey])
    ) {
      store.draftFlags[numKey] = normalizeNullableNumber(sf[numKey]);
    }
  }
  if (normalizeSecurityMode(store.draftFlags.security) === normalizeSecurityMode(submittedFlags.security)) {
    store.draftFlags.security = normalizeSecurityMode(sf.security);
  }
}

export function canRememberLlmKey() {
  return ["available", "locked"].includes(store.state.health.llm?.key_storage);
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
    normalizeProvider(llm.provider) === normProv;

  const rawSource = hasPerProviderSources
    ? String(llm.key_sources[normProv] || "")
    : activeMatchesProvider && llm && typeof llm.key_source === "string"
      ? llm.key_source
      : "";
  const apiKeySet = hasPerProviderSet
    ? Boolean(llm.api_keys_set[normProv])
    : activeMatchesProvider && Boolean(llm && llm.api_key_set);
  if (rawSource === "other_url") {
    return {
      keySource: rawSource,
      isSet: false,
      label: "Ключ для другого URL",
      badgeCls: "badge badge-amber",
      pillCls: "mini-pill is-warn",
    };
  }
  const keySource =
    ["session", "saved", "env", "none"].includes(rawSource)
      ? rawSource
      : apiKeySet
        ? "env"
        : "none";
  const isSet = keySource === "session" || keySource === "saved" || keySource === "env" || apiKeySet;

  if (keySource === "session" || keySource === "saved") {
    return {
      keySource,
      isSet: true,
      label: keySource === "saved" ? "Ключ: сохранён" : "Ключ: в памяти",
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
    badgeCls: "badge badge-amber",
    pillCls: "mini-pill is-warn",
  };
}

export function hasActiveLlmApiKey(curState = store.state) {
  const llm = curState?.health?.llm;
  const activeProvider = normalizeProvider(
    curState?.session?.flags?.provider || llm?.provider
  );
  return getLlmKeyMeta(llm, activeProvider).isSet;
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

export function isValidBaseUrl(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return true;
  const authority = /^https?:\/\/([^/?#\\]+)/i.exec(raw)?.[1];
  if (!authority || authority.includes("@") || /[\s\x00-\x1f\x7f\\]/.test(raw)) return false;
  try {
    return Boolean(new URL(raw).hostname);
  } catch {
    return false;
  }
}

export function getBaseUrlConfirmationState(provider, baseUrl) {
  const normProv = normalizeProvider(provider);
  const normUrl = normalizeBaseUrlForCompare(baseUrl);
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
  const meta = LLM_PROVIDER_META[normProv] || LLM_PROVIDER_META.aimlapi;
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
  const meta = LLM_PROVIDER_META[normProv] || LLM_PROVIDER_META.aimlapi;
  const cleanUrl = normalizeBaseUrlForCompare(baseUrl);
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

  return {
    models: list,
    fromServer: Boolean(cached && cached.ok),
    serverCount: cached && Array.isArray(cached.models) ? cached.models.length : 0,
    error: cached && typeof cached.error === "string" ? cached.error : "",
  };
}
