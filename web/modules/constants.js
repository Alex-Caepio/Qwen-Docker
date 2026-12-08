export const THEME_STORAGE_KEY = "qwen-ui-theme";
export const TOKEN_STORAGE_KEY = "qwen-ui-token";
export const MAX_LOGS = 4000;
export const SSE_CONNECT_TIMEOUT_MS = 3500;
export const SSE_HEARTBEAT_TIMEOUT_MS = 32000;
export const POLL_INTERVAL_VISIBLE_MS = 1500;
export const POLL_INTERVAL_HIDDEN_MS = 10000;
export const SSE_RETRY_INTERVAL_MS = 12000;
export const SSE_TRANSIENT_BACKOFF_MS = [800, 2000];
export const APPROVAL_SHORTCUT_DEBOUNCE_MS = 350;

export const SCOPE_TEMPLATES = {
  local:
    "Разрешён только встроенный локальный тест. Внешние цели запрещены. Секреты не выводить в чат.",
  "web-audit": [
    "# Авторизованный веб-аудит (шаблон)",
    "",
    "## Разрешённые цели",
    "- http://127.0.0.1:8080",
    "- https://target.example.local (укажите свой авторизованный домен)",
    "",
    "## Ограничения и лимиты",
    "- Запрещены атаки типа DoS/нагрузочное тестирование и деструктивные действия.",
    "- Запрещён выход за пределы указанных доменов и подсетей.",
    "- Скорость активного сканирования: не более 10 запросов/сек.",
    "- Секреты, пароли, токены и cookies не выводить в чат в открытом виде.",
  ].join("\n"),
};

export const VALID_LLM_PROVIDERS = ["aimlapi", "openai"];

export const LLM_PROVIDER_META = {
  aimlapi: {
    title: "AI/ML API",
    envVar: "AIMLAPI_API_KEY",
    defaultModel: "aimlapi/qwen4-35b-a3b-uncensored",
    modelPlaceholder: "aimlapi/qwen4-35b-a3b-uncensored",
    defaultBaseUrl: "https://api.aimlapi.com/v1",
    suggestedModels: [
      "aimlapi/qwen4-35b-a3b-uncensored",
      "alibaba/qwen4-35b-a3b",
      "alibaba/qwen4-max",
      "alibaba/qwen3.8-flash",
      "alibaba/qwen3.8-max",
      "openai/gpt-4o-mini",
    ],
  },
  openai: {
    title: "OpenAI / Compatible API",
    envVar: "OPENAI_API_KEY",
    defaultModel: "gpt-4o-mini",
    modelPlaceholder: "gpt-4o-mini (или ID модели)",
    defaultBaseUrl: "https://api.openai.com/v1",
    suggestedModels: [
      "gpt-4o-mini",
      "gpt-4o",
      "o3-mini",
    ],
  },
};

export const VALID_SECURITY_MODES = ["auto", "apparmor", "unconfined", "seccomp"];

export function normalizeProvider(value) {
  const p = String(value || "").trim().toLowerCase();
  return VALID_LLM_PROVIDERS.includes(p) ? p : "aimlapi";
}

export function normalizeSecurityMode(value) {
  const mode = String(value || "").trim().toLowerCase();
  return VALID_SECURITY_MODES.includes(mode) ? mode : "auto";
}

export const NULLABLE_NUMERIC_FLAG_KEYS = [
  "max_steps",
  "read_timeout",
  "max_tokens",
  "history_limit",
  "token_limit",
  "temperature",
];

export const ADVANCED_BOOL_FLAG_KEYS = ["host_network", "local_llm_uds"];

export function normalizeNullableNumber(value) {
  if (value === null || value === undefined || typeof value === "boolean") {
    return null;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const num = Number(trimmed);
    return Number.isFinite(num) ? num : null;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  return null;
}

export function normalizeBaseUrlForCompare(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

export const DEFAULT_STATE = {
  state_seq: 0,
  session: {
    status: "stopped",
    phase: "idle",
    browser_enabled: false,
    browser_takeover: false,
    active_tool: null,
    step: 0,
    max_steps: 300,
    step_limit_reached: false,
    flags: {
      provider: "aimlapi",
      model: "",
      base_url: "",
      network: false,
      login: false,
      security: "auto",
      bypass_permissions: false,
      host_network: false,
      local_llm_uds: false,
      max_steps: null,
      read_timeout: null,
      max_tokens: null,
      history_limit: null,
      token_limit: null,
      temperature: null,
    },
    tools: [],
    mcp_servers: {},
    history_bytes: 0,
    history_limit: 768000,
    last_error: null,
    active_session_id: "",
    active_session_title: "",
  },
  health: {
    llm: {
      ok: false,
      provider: "aimlapi",
      url: "https://api.aimlapi.com/v1",
      model: "aimlapi/qwen4-35b-a3b-uncensored",
      api_key_set: false,
      key_source: "none",
      api_keys_set: { aimlapi: false, openai: false },
      key_sources: { aimlapi: "none", openai: "none" },
      detail: "Ожидание проверки...",
    },
    docker: {
      ok: false,
      image: "",
      image_exists: false,
      image_stale: false,
      apparmor_loaded: false,
      apparmor_enabled: true,
      apparmor_restrict_userns: false,
      unprivileged_userns_disabled: false,
      selinux: false,
      rootless: false,
      building: false,
      detail: "Ожидание проверки...",
    },
  },
  scope: {
    content: "",
    dirty_since_session: false,
  },
  messages: [],
  sessions: [],
  pending_approval: null,
  logs: [],
};
