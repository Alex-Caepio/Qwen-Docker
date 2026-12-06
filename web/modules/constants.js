export const THEME_STORAGE_KEY = "qwen-ui-theme";
export const TOKEN_STORAGE_KEY = "qwen-ui-token";
export const MAX_LOGS = 1000;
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
  "caido-passive": [
    "# Только пассивный анализ истории Caido",
    "",
    "- Разрешено анализировать только уже записанные запросы в Caido (caido_list_requests, caido_get_request).",
    "- Активная отправка запросов через caido_send_request, Playwright и сетевые сканеры в Bash запрещена.",
    "- Секреты и токены в ответе маскировать.",
  ].join("\n"),
};

export const VALID_LLM_PROVIDERS = ["ollama", "aimlapi", "openai"];

export const LLM_PROVIDER_META = {
  ollama: {
    title: "Ollama",
    defaultModel: "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M",
    modelPlaceholder: "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M",
    defaultBaseUrl: "http://127.0.0.1:11434",
    suggestedModels: [
      "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M",
    ],
  },
  aimlapi: {
    title: "AI/ML API",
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
    title: "OpenAI API",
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
  return VALID_LLM_PROVIDERS.includes(p) ? p : "ollama";
}

export function normalizeSecurityMode(value) {
  const mode = String(value || "").trim().toLowerCase();
  return VALID_SECURITY_MODES.includes(mode) ? mode : "auto";
}

export function normalizeBaseUrlForCompare(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

export const DEFAULT_STATE = {
  state_seq: 0,
  session: {
    status: "stopped",
    phase: "idle",
    flags: {
      provider: "ollama",
      model: "",
      base_url: "",
      caido: false,
      network: false,
      proxy: false,
      login: false,
      security: "auto",
      bypass_permissions: false,
    },
    tools: [],
    mcp_servers: {},
    history_bytes: 0,
    history_limit: 14000,
    last_error: null,
  },
  health: {
    ollama: {
      ok: false,
      url: "http://127.0.0.1:11434",
      model: "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M",
      model_installed: false,
      model_loaded: false,
      detail: "Ожидание проверки...",
    },
    llm: {
      ok: false,
      provider: "ollama",
      url: "http://127.0.0.1:11434",
      model: "hf.co/AtomicChat/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M",
      api_key_set: false,
      key_source: "none",
      detail: "Ожидание проверки...",
    },
    caido: {
      ok: false,
      url: "http://127.0.0.1:8080",
      token_exists: false,
      cert_exists: false,
      detail: "Ожидание проверки...",
    },
    docker: {
      ok: false,
      image: "qwen-caido:1",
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
  pending_approval: null,
  caido_login: {
    running: false,
    url: null,
    code: null,
  },
  logs: [],
};
