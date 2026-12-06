(() => {
  "use strict";

  const THEME_STORAGE_KEY = "qwen-ui-theme";
  const TOKEN_STORAGE_KEY = "qwen-ui-token";
  const MAX_LOGS = 1000;
  const SSE_CONNECT_TIMEOUT_MS = 3500;
  const POLL_INTERVAL_VISIBLE_MS = 1500;
  const POLL_INTERVAL_HIDDEN_MS = 10000;
  const SSE_RETRY_INTERVAL_MS = 12000;

  const SCOPE_TEMPLATES = {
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

  const VALID_LLM_PROVIDERS = ["ollama", "aimlapi", "openai"];

  const LLM_PROVIDER_META = {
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
      defaultModel: "aimlapi/qwen4-35b-a3b-uncensored",
      modelPlaceholder: "gpt-4o-mini (или ID модели)",
      defaultBaseUrl: "https://api.aimlapi.com/v1",
      suggestedModels: [
        "aimlapi/qwen4-35b-a3b-uncensored",
        "openai/gpt-4o-mini",
      ],
    },
  };

  function normalizeProvider(value) {
    const p = String(value || "").trim().toLowerCase();
    return VALID_LLM_PROVIDERS.includes(p) ? p : "ollama";
  }

  const VALID_SECURITY_MODES = ["auto", "apparmor", "unconfined", "seccomp"];

  function normalizeSecurityMode(value) {
    const mode = String(value || "").trim().toLowerCase();
    return VALID_SECURITY_MODES.includes(mode) ? mode : "auto";
  }

  const DEFAULT_STATE = {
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
        bypass_permissions: true,
      },
      tools: [],
      mcp_servers: {},
      history_bytes: 0,
      history_limit: 22000,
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

  let state = structuredClone(DEFAULT_STATE);
  let draftFlags = structuredClone(DEFAULT_STATE.session.flags);
  let flagsInitialized = false;
  let flagsDirty = false;

  let memoryAuthToken = "";
  let sseSource = null;
  let sseStatus = "connecting"; // connecting | connected | fallback | disconnected
  let sseConnected = false;
  let ssePreferTokenQuery = false;
  let sseWatchdogId = null;
  let sseRetryTimerId = null;
  let pollTimerId = null;
  let pollActive = false;
  let stateFetchInFlight = false;
  let lastStateOk = null;
  let lastStateFetchAt = 0;
  let isPageUnloading = false;

  let phaseKey = "";
  let phaseStartedAt = Date.now();
  let timerIntervalId = null;

  let currentApprovalId = null;
  let approvalAppearedAt = 0;
  let approvalSubmittingId = null;
  let lastPromptSentAt = 0;

  let unreadLogsCount = 0;
  let initialStateLoaded = false;
  let initialModelsLoaded = false;
  let activeLogFilter = "all";
  let lastRenderedLogCount = 0;
  let apparmorBannerDismissed = false;
  let lastApparmorBannerKey = null;

  const modelsCache = new Map();
  let modelsFetchSeq = 0;
  let lastRenderedModelListKey = "";

  const toolOpenState = new Map();
  const renderedMessageCache = new Map();
  const pendingStreamMessageIds = new Set();
  let streamRafId = null;
  let pendingStreamForceScroll = false;
  const inFlight = {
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
  };

  const $ = (id) => document.getElementById(id);

  const els = {
    sidebarToggleBtn: $("sidebar-toggle-btn"),
    sidebarCloseBtn: $("sidebar-close-btn"),
    sidebarBackdrop: $("sidebar-backdrop"),
    sidebar: $("sidebar"),

    headerPhasePill: $("header-phase-pill"),
    headerPhaseLabel: $("header-phase-label"),
    headerPhaseTimer: $("header-phase-timer"),
    sessionStatusPill: $("session-status-pill"),
    sessionStatusText: $("session-status-text"),
    sseIndicator: $("sse-indicator"),
    openLogsBtn: $("open-logs-btn"),
    logsBadge: $("logs-badge"),
    themeToggleBtn: $("theme-toggle-btn"),

    refreshHealthBtn: $("refresh-health-btn"),
    healthOllama: $("health-ollama"),
    healthLlmTitle: $("health-llm-title"),
    healthOllamaBadge: $("health-ollama-badge"),
    healthOllamaModel: $("health-ollama-model"),
    healthLlmPills: $("health-llm-pills"),
    healthLlmKey: $("health-llm-key"),
    healthOllamaDetail: $("health-ollama-detail"),

    healthCaido: $("health-caido"),
    healthCaidoBadge: $("health-caido-badge"),
    healthCaidoToken: $("health-caido-token"),
    healthCaidoCert: $("health-caido-cert"),
    healthCaidoDetail: $("health-caido-detail"),

    healthDocker: $("health-docker"),
    healthDockerBadge: $("health-docker-badge"),
    healthDockerImage: $("health-docker-image"),
    healthDockerApparmor: $("health-docker-apparmor"),
    healthDockerDetail: $("health-docker-detail"),
    buildImageBtn: $("build-image-btn"),
    buildImageBtnText: $("build-image-btn-text"),

    flagProvider: $("flag-provider"),
    flagModel: $("flag-model"),
    llmModelList: $("llm-model-list"),
    refreshModelsBtn: $("refresh-models-btn"),
    llmModelHint: $("llm-model-hint"),
    llmBaseUrlGroup: $("llm-base-url-group"),
    flagBaseUrl: $("flag-base-url"),
    llmKeySection: $("llm-key-section"),
    llmKeyStatus: $("llm-key-status"),
    llmApiKeyInput: $("llm-api-key-input"),
    llmKeySaveBtn: $("llm-key-save-btn"),
    llmKeyClearBtn: $("llm-key-clear-btn"),
    llmRestartHint: $("llm-restart-hint"),

    flagsDirtyBadge: $("flags-dirty-badge"),
    flagCaido: $("flag-caido"),
    flagCaidoTokenWarn: $("flag-caido-token-warn"),
    inlineCaidoLoginBtn: $("inline-caido-login-btn"),
    flagNetwork: $("flag-network"),
    flagNetworkWarning: $("flag-network-warning"),
    flagProxy: $("flag-proxy"),
    flagLogin: $("flag-login"),
    flagBypass: $("flag-bypass"),
    flagBypassWarning: $("flag-bypass-warning"),
    flagSecurity: $("flag-security"),
    securityEffectiveHint: $("security-effective-hint"),
    openCaidoLoginBtn: $("open-caido-login-btn"),
    caidoLoginActiveDot: $("caido-login-active-dot"),

    sessionStartBtn: $("session-start-btn"),
    sessionStartLabel: $("session-start-label"),
    sessionStopBtn: $("session-stop-btn"),
    chatNewBtn: $("chat-new-btn"),
    sessionLastError: $("session-last-error"),
    contextBudgetPct: $("context-budget-pct"),
    contextBudgetBar: $("context-budget-bar"),
    contextBudgetFill: $("context-budget-fill"),
    contextBudgetText: $("context-budget-text"),

    toolsTotalBadge: $("tools-total-badge"),
    mcpToolsContainer: $("mcp-tools-container"),

    scopeDirtyBadge: $("scope-dirty-badge"),
    scopePreview: $("scope-preview"),
    editScopeBtn: $("edit-scope-btn"),
    scopeApplyNewBtn: $("scope-apply-new-btn"),

    phaseBanner: $("phase-banner"),
    phaseBannerTitle: $("phase-banner-title"),
    phaseBannerSub: $("phase-banner-sub"),
    phaseBannerTimer: $("phase-banner-timer"),

    apparmorBanner: $("apparmor-banner"),
    apparmorIconInfo: $("apparmor-icon-info"),
    apparmorIconWarn: $("apparmor-icon-warn"),
    apparmorBannerTitle: $("apparmor-banner-title"),
    apparmorBannerCmdRow: $("apparmor-banner-cmd-row"),
    apparmorCmd: $("apparmor-cmd"),
    copyApparmorCmdBtn: $("copy-apparmor-cmd-btn"),
    switchUnconfinedBtn: $("switch-unconfined-btn"),
    recheckApparmorBtn: $("recheck-apparmor-btn"),
    dismissApparmorBtn: $("dismiss-apparmor-btn"),

    chatScroll: $("chat-scroll"),
    emptyState: $("empty-state"),
    emptyStatusHint: $("empty-status-hint"),
    emptyStartBtn: $("empty-start-btn"),
    emptyBuildBtn: $("empty-build-btn"),
    emptyScopeBtn: $("empty-scope-btn"),
    emptyPrompts: $("empty-prompts"),
    messagesList: $("messages-list"),

    approvalDock: $("approval-dock"),
    approvalCategoryBadge: $("approval-category-badge"),
    approvalToolName: $("approval-tool-name"),
    approvalNetworkWarn: $("approval-network-warn"),
    approvalHighlights: $("approval-highlights"),
    approvalJsonDetails: $("approval-json-details"),
    approvalArgsJson: $("approval-args-json"),
    approveNoBtn: $("approve-no-btn"),
    approveYesBtn: $("approve-yes-btn"),

    composerForm: $("composer-form"),
    composerInput: $("composer-input"),
    composerBypassBtn: $("composer-bypass-btn"),
    composerBypassText: $("composer-bypass-text"),
    composerNewBtn: $("composer-new-btn"),
    composerSendBtn: $("composer-send-btn"),

    scopeModal: $("scope-modal"),
    scopeEditorTextarea: $("scope-editor-textarea"),
    scopeEditorStats: $("scope-editor-stats"),
    scopeSaveBtn: $("scope-save-btn"),

    caidoLoginModal: $("caido-login-modal"),
    caidoModalTokenBadge: $("caido-modal-token-badge"),
    caidoModalRunningBadge: $("caido-modal-running-badge"),
    caidoAuthBox: $("caido-auth-box"),
    caidoUrlRow: $("caido-url-row"),
    caidoAuthUrl: $("caido-auth-url"),
    caidoAuthUrlText: $("caido-auth-url-text"),
    caidoCopyUrlBtn: $("caido-copy-url-btn"),
    caidoCodeRow: $("caido-code-row"),
    caidoAuthCode: $("caido-auth-code"),
    caidoCopyCodeBtn: $("caido-copy-code-btn"),
    caidoLoginStartBtn: $("caido-login-start-btn"),
    caidoLoginStopBtn: $("caido-login-stop-btn"),
    caidoLoginRefreshBtn: $("caido-login-refresh-btn"),
    caidoLoginLogs: $("caido-login-logs"),

    logsModal: $("logs-modal"),
    logsBuildStatus: $("logs-build-status"),
    logsFilterBar: $("logs-filter-bar"),
    logsAutoscroll: $("logs-autoscroll"),
    logsCopyBtn: $("logs-copy-btn"),
    logsStream: $("logs-stream"),

    toastContainer: $("toast-container"),
  };

  /* ---------------- Theme ---------------- */

  function initTheme() {
    let saved = "dark";
    try {
      const val = localStorage.getItem(THEME_STORAGE_KEY);
      if (val === "light" || val === "dark") saved = val;
    } catch (_) {
      /* ignore storage errors */
    }
    applyTheme(saved);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const nextLabel = theme === "dark" ? "Включить светлую тему" : "Включить тёмную тему";
    els.themeToggleBtn.setAttribute("aria-label", nextLabel);
    els.themeToggleBtn.title = nextLabel;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (_) {
      /* ignore */
    }
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  }

  /* ---------------- Utilities ---------------- */

  function isSafeHttpUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return false;
    try {
      const parsed = new URL(raw.trim());
      return parsed.protocol === "http:" || parsed.protocol === "https:";
    } catch (_) {
      return false;
    }
  }

  function formatBytes(n) {
    const num = Number(n) || 0;
    return num.toLocaleString("ru-RU");
  }

  function formatTimestamp(ts) {
    if (!ts) return "";
    if (/^\d{2}:\d{2}(:\d{2})?$/.test(ts)) return ts;
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return String(ts);
    return d.toLocaleTimeString("ru-RU", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function formatElapsed(ms) {
    const totalSec = Math.max(0, Math.floor(ms / 1000));
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    const pad = (v) => String(v).padStart(2, "0");
    if (hrs > 0) return `${hrs}:${pad(mins)}:${pad(secs)}`;
    return `${mins}:${pad(secs)}`;
  }

  function parseArguments(args) {
    if (args && typeof args === "object" && !Array.isArray(args)) return args;
    if (typeof args === "string") {
      try {
        const parsed = JSON.parse(args);
        if (parsed && typeof parsed === "object") return parsed;
      } catch (_) {
        /* ignore */
      }
      return { raw: args };
    }
    return {};
  }

  function getToolCategory(name) {
    const n = String(name || "");
    if (n === "bash" || n.startsWith("shell_")) {
      return { id: "shell", label: "Shell", cls: "cat-shell" };
    }
    if (n.startsWith("caido_")) {
      return { id: "caido", label: "Caido", cls: "cat-caido" };
    }
    if (n.startsWith("browser_")) {
      return { id: "playwright", label: "Playwright", cls: "cat-playwright" };
    }
    return { id: "mcp", label: "MCP", cls: "cat-mcp" };
  }

  async function copyText(text, triggerBtn) {
    const value = String(text ?? "");
    let copied = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        copied = true;
      } catch (_) {
        copied = false;
      }
    }
    if (!copied) {
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand("copy");
      } catch (_) {
        copied = false;
      }
      document.body.removeChild(ta);
    }
    if (!copied) {
      showToast("Не удалось скопировать в буфер обмена", "error");
      return;
    }
    if (triggerBtn) {
      const orig = triggerBtn.textContent;
      triggerBtn.textContent = "Скопировано";
      triggerBtn.disabled = true;
      setTimeout(() => {
        triggerBtn.textContent = orig;
        triggerBtn.disabled = false;
      }, 1400);
    }
  }

  function showToast(message, type = "info") {
    const toast = document.createElement("div");
    const typeCls =
      type === "error"
        ? "toast-error"
        : type === "ok"
          ? "toast-ok"
          : type === "amber"
            ? "toast-amber"
            : "";
    toast.className = `toast ${typeCls}`;
    const span = document.createElement("span");
    span.textContent = message;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-ghost btn-xs";
    closeBtn.textContent = "×";
    closeBtn.setAttribute("aria-label", "Закрыть уведомление");
    closeBtn.addEventListener("click", () => toast.remove());
    toast.append(span, closeBtn);
    els.toastContainer.appendChild(toast);
    setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, 5200);
  }

  function isEditableTarget(el) {
    if (!el) return false;
    const tag = el.tagName;
    return tag === "TEXTAREA" || tag === "INPUT" || tag === "SELECT" || el.isContentEditable;
  }

  function hasOpenModal() {
    return !els.scopeModal.hidden || !els.caidoLoginModal.hidden || !els.logsModal.hidden;
  }

  function openModal(modalEl) {
    modalEl.hidden = false;
    if (modalEl === els.logsModal) {
      unreadLogsCount = 0;
      renderLogsBadge();
      renderLogsModal();
    } else if (modalEl === els.caidoLoginModal) {
      renderCaidoLoginModal();
    }
  }

  function closeModal(modalEl) {
    modalEl.hidden = true;
  }

  /* ---------------- Safe XSS-Free Markdown Renderer ---------------- */

  function renderInlineMarkdown(text, parent) {
    const src = String(text || "");
    const tokenRe = /`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)|\*\*([^*]+)\*\*|__([^_]+)__|\*([^*\n]+)\*|~~([^~]+)~~/g;
    let lastIndex = 0;
    let match;

    while ((match = tokenRe.exec(src)) !== null) {
      if (match.index > lastIndex) {
        parent.appendChild(document.createTextNode(src.slice(lastIndex, match.index)));
      }
      if (match[1] !== undefined) {
        const code = document.createElement("code");
        code.textContent = match[1];
        parent.appendChild(code);
      } else if (match[2] !== undefined && match[3] !== undefined) {
        if (isSafeHttpUrl(match[3])) {
          const a = document.createElement("a");
          a.href = match[3].trim();
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = match[2];
          parent.appendChild(a);
        } else {
          parent.appendChild(document.createTextNode(match[0]));
        }
      } else if (match[4] !== undefined || match[5] !== undefined) {
        const strong = document.createElement("strong");
        renderInlineMarkdown(match[4] !== undefined ? match[4] : match[5], strong);
        parent.appendChild(strong);
      } else if (match[6] !== undefined) {
        const em = document.createElement("em");
        renderInlineMarkdown(match[6], em);
        parent.appendChild(em);
      } else if (match[7] !== undefined) {
        const del = document.createElement("del");
        renderInlineMarkdown(match[7], del);
        parent.appendChild(del);
      }
      lastIndex = tokenRe.lastIndex;
    }

    if (lastIndex < src.length) {
      parent.appendChild(document.createTextNode(src.slice(lastIndex)));
    }
  }

  function createCodeBlockElement(lang, codeText) {
    const wrap = document.createElement("div");
    wrap.className = "md-code-block";

    const header = document.createElement("div");
    header.className = "md-code-header";

    const langSpan = document.createElement("span");
    langSpan.className = "mono";
    langSpan.textContent = lang || "text";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-xs";
    copyBtn.textContent = "Копировать";
    copyBtn.addEventListener("click", () => copyText(codeText, copyBtn));

    header.append(langSpan, copyBtn);

    const pre = document.createElement("pre");
    const code = document.createElement("code");
    code.className = "md-pre-code";
    code.textContent = codeText;
    pre.appendChild(code);

    wrap.append(header, pre);
    return wrap;
  }

  function splitTableRow(line) {
    let trimmed = line.trim();
    if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
    if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
    return trimmed.split("|").map((cell) => cell.trim());
  }

  function isTableSeparator(line) {
    const trimmed = line.trim();
    if (!trimmed.includes("-")) return false;
    const cells = splitTableRow(trimmed);
    return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
  }

  function renderMarkdown(markdownText) {
    const container = document.createElement("div");
    container.className = "md-body";
    const lines = String(markdownText || "").replace(/\r\n?/g, "\n").split("\n");

    let i = 0;
    while (i < lines.length) {
      const line = lines[i];

      // Blank line
      if (!line.trim()) {
        i += 1;
        continue;
      }

      // Fenced code block
      const fenceMatch = line.match(/^\s{0,3}```([^\s`]*)\s*$/);
      if (fenceMatch) {
        const lang = fenceMatch[1] || "";
        const codeLines = [];
        i += 1;
        while (i < lines.length && !/^\s{0,3}```\s*$/.test(lines[i])) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1; // skip closing fence
        container.appendChild(createCodeBlockElement(lang, codeLines.join("\n")));
        continue;
      }

      // Heading
      const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
      if (headingMatch) {
        const level = headingMatch[1].length;
        const h = document.createElement(`h${level}`);
        renderInlineMarkdown(headingMatch[2].trim(), h);
        container.appendChild(h);
        i += 1;
        continue;
      }

      // Horizontal rule
      if (/^(\*\s*\*\s*\*|-\s*-\s*-|_\s*_\s*_)\s*$/.test(line.trim())) {
        container.appendChild(document.createElement("hr"));
        i += 1;
        continue;
      }

      // Table
      if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
        const headers = splitTableRow(line);
        i += 2;
        const wrap = document.createElement("div");
        wrap.className = "md-table-wrap";
        const table = document.createElement("table");
        const thead = document.createElement("thead");
        const headRow = document.createElement("tr");
        headers.forEach((cell) => {
          const th = document.createElement("th");
          renderInlineMarkdown(cell, th);
          headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
          const rowCells = splitTableRow(lines[i]);
          const tr = document.createElement("tr");
          headers.forEach((_, idx) => {
            const td = document.createElement("td");
            renderInlineMarkdown(rowCells[idx] ?? "", td);
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
          i += 1;
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
        continue;
      }

      // Blockquote
      if (/^\s*>\s?/.test(line)) {
        const bq = document.createElement("blockquote");
        const quoteLines = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          quoteLines.push(lines[i].replace(/^\s*>\s?/, ""));
          i += 1;
        }
        const p = document.createElement("p");
        quoteLines.forEach((ql, idx) => {
          if (idx > 0) p.appendChild(document.createElement("br"));
          renderInlineMarkdown(ql, p);
        });
        bq.appendChild(p);
        container.appendChild(bq);
        continue;
      }

      // Unordered list
      if (/^\s*[-*+]\s+/.test(line)) {
        const ul = document.createElement("ul");
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          const li = document.createElement("li");
          renderInlineMarkdown(lines[i].replace(/^\s*[-*+]\s+/, ""), li);
          ul.appendChild(li);
          i += 1;
        }
        container.appendChild(ul);
        continue;
      }

      // Ordered list
      if (/^\s*\d+[.)]\s+/.test(line)) {
        const ol = document.createElement("ol");
        while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
          const li = document.createElement("li");
          renderInlineMarkdown(lines[i].replace(/^\s*\d+[.)]\s+/, ""), li);
          ol.appendChild(li);
          i += 1;
        }
        container.appendChild(ol);
        continue;
      }

      // Paragraph
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^\s{0,3}```/.test(lines[i]) &&
        !/^(#{1,6})\s+/.test(lines[i]) &&
        !/^\s*>\s?/.test(lines[i]) &&
        !/^\s*[-*+]\s+/.test(lines[i]) &&
        !/^\s*\d+[.)]\s+/.test(lines[i]) &&
        !/^(\*\s*\*\s*\*|-\s*-\s*-|_\s*_\s*_)\s*$/.test(lines[i].trim())
      ) {
        if (lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
          break;
        }
        pLines.push(lines[i]);
        i += 1;
      }
      const p = document.createElement("p");
      pLines.forEach((pl, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        renderInlineMarkdown(pl, p);
      });
      container.appendChild(p);
    }

    return container;
  }

  /* ---------------- Auth Token, API & SSE ---------------- */

  function initAuthToken() {
    try {
      const params = new URLSearchParams(window.location.search);
      const urlToken = params.get("token");
      if (urlToken) {
        memoryAuthToken = urlToken;
        try {
          sessionStorage.setItem(TOKEN_STORAGE_KEY, urlToken);
        } catch (_) {
          /* ignore storage errors */
        }
        return;
      }
    } catch (_) {
      /* ignore URL parse errors */
    }
    try {
      const saved = sessionStorage.getItem(TOKEN_STORAGE_KEY);
      if (saved) memoryAuthToken = saved;
    } catch (_) {
      /* ignore storage errors */
    }
  }

  function getAuthToken() {
    try {
      const saved = sessionStorage.getItem(TOKEN_STORAGE_KEY);
      if (saved) return saved;
    } catch (_) {
      /* ignore storage errors */
    }
    return memoryAuthToken;
  }

  function buildApiHeaders(extra = {}) {
    const headers = { Accept: "application/json", ...extra };
    const token = getAuthToken();
    if (token) {
      headers["X-Qwen-Token"] = token;
    }
    return headers;
  }

  function buildApiError(res, data, text) {
    const detail = data?.error || data?.detail || data?.message || text || `HTTP ${res.status}`;
    const err = new Error(detail);
    err.status = res.status;
    err.data = data;
    return err;
  }

  async function apiGet(path) {
    const res = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: buildApiHeaders(),
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    if (!res.ok) {
      throw buildApiError(res, data, text);
    }
    return data;
  }

  async function apiPost(path, body = {}) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: buildApiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(body),
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    if (!res.ok) {
      throw buildApiError(res, data, text);
    }
    if (data && typeof data === "object") {
      const nextState =
        data.session && data.health
          ? data
          : data.state && data.state.session && data.state.health
            ? data.state
            : null;
      if (nextState) {
        applyState(nextState, {
          preventStartingRegression: path === "/api/session/start",
        });
      } else {
        if (data.health && typeof data.health === "object") {
          state.health = normalizeHealth(data.health);
          renderHealth();
          renderFlags();
        }
        if (typeof data.content === "string" && "dirty_since_session" in data) {
          state.scope = { ...DEFAULT_STATE.scope, ...data };
          renderScopeCard();
        }
      }
    }
    return data;
  }

  async function fetchState({ quiet = false } = {}) {
    if (stateFetchInFlight) return lastStateOk === true;
    stateFetchInFlight = true;
    const prevStatus = sseStatus;
    try {
      const data = await apiGet("/api/state");
      lastStateOk = true;
      lastStateFetchAt = Date.now();
      if (data && typeof data === "object") {
        applyState(data);
      }
      if (sseStatus === "disconnected") {
        setSseStatus("fallback");
        if (!sseSource && !isPageUnloading) {
          connectSSE({ silent: true });
        }
      }
      return true;
    } catch (err) {
      lastStateOk = false;
      lastStateFetchAt = Date.now();
      if (sseStatus === "fallback" || sseStatus === "disconnected") {
        setSseStatus("disconnected");
      }
      if (!quiet || (prevStatus === "fallback" && sseStatus === "disconnected")) {
        showToast(`Ошибка загрузки состояния: ${err.message}`, "error");
      }
      return false;
    } finally {
      stateFetchInFlight = false;
    }
  }

  function setSseStatus(status) {
    sseStatus = status;
    els.sseIndicator.classList.remove(
      "sse-connected",
      "sse-connecting",
      "sse-fallback",
      "sse-disconnected"
    );
    els.sseIndicator.classList.add(`sse-${status}`);
    const labelMap = {
      connected: "Подключено",
      connecting: "Подключение...",
      fallback: "Опрос HTTP",
      disconnected: "Нет связи",
    };
    const titleMap = {
      connected:
        "SSE-соединение активно (обновления в реальном времени). Нажмите для повторного подключения.",
      connecting: "Установка SSE-соединения с сервером... Нажмите для повторной попытки.",
      fallback:
        "SSE не ответил (проверьте прокси браузера для 127.0.0.1, например Caido на 127.0.0.1:8080) — активен опрос HTTP. Нажмите для повтора SSE.",
      disconnected:
        "Нет связи с сервером (SSE и опрос /api/state недоступны). Нажмите для повторной попытки.",
    };
    const text = labelMap[status] || status;
    const title = titleMap[status] || text;
    els.sseIndicator.querySelector(".sse-text").textContent = text;
    els.sseIndicator.title = title;
    els.sseIndicator.setAttribute("aria-label", `Статус подключения: ${text}`);
  }

  function clearSseWatchdog() {
    if (sseWatchdogId !== null) {
      clearTimeout(sseWatchdogId);
      sseWatchdogId = null;
    }
  }

  function clearSseRetryTimer() {
    if (sseRetryTimerId !== null) {
      clearTimeout(sseRetryTimerId);
      sseRetryTimerId = null;
    }
  }

  function closeSSE() {
    clearSseWatchdog();
    if (sseSource) {
      try {
        sseSource.onerror = null;
        sseSource.close();
      } catch (_) {
        /* ignore */
      }
      sseSource = null;
    }
  }

  function getPollIntervalMs() {
    return document.hidden ? POLL_INTERVAL_HIDDEN_MS : POLL_INTERVAL_VISIBLE_MS;
  }

  function stopPolling() {
    pollActive = false;
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
  }

  function scheduleNextPoll(delayMs = getPollIntervalMs()) {
    if (pollTimerId !== null) {
      clearTimeout(pollTimerId);
      pollTimerId = null;
    }
    if (!pollActive || isPageUnloading) return;
    pollTimerId = setTimeout(async () => {
      pollTimerId = null;
      if (!pollActive || isPageUnloading) return;
      await fetchState({ quiet: true });
      if (pollActive && !isPageUnloading) {
        scheduleNextPoll(getPollIntervalMs());
      }
    }, delayMs);
  }

  function startPolling({ immediate = false } = {}) {
    if (isPageUnloading) return;
    const wasActive = pollActive;
    pollActive = true;
    if (immediate && !stateFetchInFlight) {
      if (pollTimerId !== null) {
        clearTimeout(pollTimerId);
        pollTimerId = null;
      }
      fetchState({ quiet: true }).then(() => {
        if (pollActive && !isPageUnloading) {
          scheduleNextPoll(getPollIntervalMs());
        }
      });
      return;
    }
    if (!wasActive || pollTimerId === null) {
      scheduleNextPoll(getPollIntervalMs());
    }
  }

  function scheduleSseRetry() {
    clearSseRetryTimer();
    if (isPageUnloading) return;
    sseRetryTimerId = setTimeout(() => {
      sseRetryTimerId = null;
      if (isPageUnloading || sseConnected) return;
      connectSSE({ silent: true });
    }, SSE_RETRY_INTERVAL_MS);
  }

  function markSseConnected() {
    sseConnected = true;
    clearSseWatchdog();
    clearSseRetryTimer();
    stopPolling();
    setSseStatus("connected");
  }

  function enterFallbackMode({ checkStateNow = false } = {}) {
    closeSSE();
    const shouldFetchNow =
      !stateFetchInFlight &&
      (checkStateNow || Date.now() - lastStateFetchAt >= 1000);
    sseConnected = false;
    const nextStatus = lastStateOk === false ? "disconnected" : "fallback";
    setSseStatus(nextStatus);
    startPolling({ immediate: shouldFetchNow });
    scheduleSseRetry();
  }

  function buildSseUrl(useTokenQuery) {
    if (!useTokenQuery) return "/api/events";
    const token = getAuthToken();
    if (!token) return "/api/events";
    return `/api/events?token=${encodeURIComponent(token)}`;
  }

  function connectSSE({ silent = false, forceTokenQuery = false } = {}) {
    if (isPageUnloading) return;
    closeSSE();
    clearSseRetryTimer();
    sseConnected = false;

    const token = getAuthToken();
    const useTokenQuery = Boolean(
      token &&
        (forceTokenQuery || ssePreferTokenQuery || navigator.cookieEnabled === false)
    );

    if (!silent) {
      setSseStatus("connecting");
    }

    const source = new EventSource(buildSseUrl(useTokenQuery));
    sseSource = source;

    sseWatchdogId = setTimeout(() => {
      sseWatchdogId = null;
      if (sseSource !== source || sseConnected || isPageUnloading) return;
      enterFallbackMode();
    }, SSE_CONNECT_TIMEOUT_MS);

    const onConnectedEvent = () => {
      if (sseSource !== source || isPageUnloading) return;
      if (useTokenQuery) {
        ssePreferTokenQuery = true;
      }
      if (!sseConnected) {
        markSseConnected();
      }
    };

    source.addEventListener("open", onConnectedEvent);

    source.addEventListener("snapshot", (ev) => {
      onConnectedEvent();
      try {
        const data = JSON.parse(ev.data);
        applyState(data);
      } catch (_) {
        /* ignore parse errors */
      }
    });

    source.addEventListener("state", (ev) => {
      onConnectedEvent();
      try {
        const data = JSON.parse(ev.data);
        applyState(data);
      } catch (_) {
        /* ignore */
      }
    });

    source.addEventListener("assistant_delta", (ev) => {
      if (sseSource !== source || isPageUnloading) return;
      onConnectedEvent();
      try {
        const data = JSON.parse(ev.data);
        handleAssistantDelta(data);
      } catch (_) {
        /* ignore */
      }
    });

    source.addEventListener("log", (ev) => {
      if (sseSource !== source || isPageUnloading) return;
      try {
        const entry = JSON.parse(ev.data);
        appendLog(entry);
      } catch (_) {
        /* ignore */
      }
    });

    source.onerror = () => {
      if (sseSource !== source || isPageUnloading) return;
      if (!sseConnected && !useTokenQuery && getAuthToken()) {
        connectSSE({ silent, forceTokenQuery: true });
        return;
      }
      enterFallbackMode({ checkStateNow: sseConnected });
    };
  }

  function handleSseIndicatorClick() {
    if (isPageUnloading) return;
    ssePreferTokenQuery = false;
    stopPolling();
    clearSseRetryTimer();
    lastStateOk = null;
    fetchState({ quiet: false });
    connectSSE({ silent: false });
  }

  function teardownSseOnUnload() {
    isPageUnloading = true;
    cancelScheduledStreamingFlush();
    closeSSE();
    stopPolling();
    clearSseRetryTimer();
  }

  /* ---------------- State Management ---------------- */

  function normalizeHealth(rawHealth) {
    const h = rawHealth && typeof rawHealth === "object" ? rawHealth : {};
    const hasLlm = h.llm && typeof h.llm === "object";
    return {
      ollama: { ...DEFAULT_STATE.health.ollama, ...(h.ollama || {}) },
      llm: hasLlm ? { ...DEFAULT_STATE.health.llm, ...h.llm } : null,
      caido: { ...DEFAULT_STATE.health.caido, ...(h.caido || {}) },
      docker: { ...DEFAULT_STATE.health.docker, ...(h.docker || {}) },
    };
  }

  function normalizeState(raw) {
    const next = raw && typeof raw === "object" ? raw : {};
    const rawSession = next.session && typeof next.session === "object" ? next.session : {};
    const rawFlags = rawSession.flags || {};
    const parsedBytes = Number(rawSession.history_bytes);
    const parsedLimit = Number(rawSession.history_limit);
    return {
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
          provider: normalizeProvider(rawFlags.provider),
          model: String(rawFlags.model ?? ""),
          base_url: String(rawFlags.base_url ?? ""),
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

  function applyState(raw, { preventStartingRegression = false } = {}) {
    // Do not let a slower POST /api/session/start response overwrite an already-running SSE ready state
    if (
      preventStartingRegression &&
      state.session.status === "running" &&
      raw?.session?.status === "starting"
    ) {
      return;
    }
    cancelScheduledStreamingFlush();
    const prevLogCount = state.logs.length;
    state = normalizeState(raw);

    if (!flagsInitialized) {
      draftFlags = { ...state.session.flags };
      flagsInitialized = true;
      flagsDirty = false;
    } else if (!flagsDirty) {
      const optimisticBypass = draftFlags.bypass_permissions;
      draftFlags = { ...state.session.flags };
      if (inFlight.bypass) {
        draftFlags.bypass_permissions = optimisticBypass;
      }
    } else if (state.session.status === "running" && !inFlight.bypass) {
      // Bypass toggles live via POST /api/session/bypass even when restart-only flags are dirty
      draftFlags.bypass_permissions = Boolean(state.session.flags.bypass_permissions);
    }

    const nextPendingId = state.pending_approval ? state.pending_approval.id : null;
    if (nextPendingId !== currentApprovalId) {
      currentApprovalId = nextPendingId;
      approvalAppearedAt = nextPendingId ? Date.now() : 0;
      approvalSubmittingId = null;
      if (els.approvalJsonDetails) {
        els.approvalJsonDetails.open = false;
      }
    }

    if (!initialStateLoaded) {
      initialStateLoaded = true;
    } else if (els.logsModal.hidden && state.logs.length > prevLogCount) {
      unreadLogsCount += state.logs.length - prevLogCount;
    }

    updatePhaseTimerTracking();
    renderAll();

    if (!initialModelsLoaded) {
      initialModelsLoaded = true;
      handleRefreshModels({ quiet: true });
    }
  }

  function appendLog(entry) {
    if (!entry || typeof entry !== "object") return;
    const item = {
      ts: entry.ts || new Date().toISOString(),
      source: entry.source || "server",
      text: entry.text ?? "",
    };
    state.logs.push(item);
    if (state.logs.length > MAX_LOGS) {
      state.logs = state.logs.slice(-MAX_LOGS);
      lastRenderedLogCount = 0;
    }
    if (els.logsModal.hidden) {
      unreadLogsCount += 1;
      renderLogsBadge();
    } else {
      renderLogsModal();
    }
    if (!els.caidoLoginModal.hidden) {
      renderCaidoLoginLogs();
    }
  }

  function updatePhaseTimerTracking() {
    const st = state.session.status;
    const ph = state.session.phase;
    const active = st === "starting" || (st === "running" && ph !== "idle");
    const nextKey = active ? `${st}:${ph}` : "";

    if (nextKey !== phaseKey) {
      phaseKey = nextKey;
      phaseStartedAt = Date.now();
    }

    if (active && !timerIntervalId) {
      timerIntervalId = setInterval(renderPhaseTimersOnly, 500);
    } else if (!active && timerIntervalId) {
      clearInterval(timerIntervalId);
      timerIntervalId = null;
    }
  }

  function renderPhaseTimersOnly() {
    const formatted = formatElapsed(Date.now() - phaseStartedAt);
    els.headerPhaseTimer.textContent = formatted;
    els.phaseBannerTimer.textContent = formatted;
  }

  /* ---------------- Rendering ---------------- */

  function renderAll() {
    renderHeader();
    renderHealth();
    renderFlags();
    renderSessionAndBudget();
    renderMcpTools();
    renderScopeCard();
    renderPhaseBanner();
    renderMessages();
    renderApprovalDock();
    renderComposer();
    renderLogsBadge();
    if (!els.caidoLoginModal.hidden) {
      renderCaidoLoginModal();
    }
    if (!els.logsModal.hidden) {
      renderLogsModal();
    }
  }

  function renderHeader() {
    const st = state.session.status;
    const ph = state.session.phase;

    els.sessionStatusPill.className = `status-pill status-${st}`;
    const statusLabels = {
      stopped: "Остановлена",
      starting: "Запуск...",
      running: "Активна",
      error: "Ошибка",
    };
    els.sessionStatusText.textContent = statusLabels[st] || st;

    const showPhase = st === "starting" || (st === "running" && ph !== "idle");
    els.headerPhasePill.hidden = !showPhase;
    if (showPhase) {
      const label =
        st === "starting"
          ? "Запуск MCP..."
          : ph === "waiting_approval"
            ? "Ожидает подтверждения..."
            : ph === "running_tool"
              ? "Выполняет инструмент..."
              : ph === "streaming"
                ? "Генерирует ответ..."
                : "Думает...";
      els.headerPhaseLabel.textContent = label;
      els.headerPhasePill.classList.toggle("phase-waiting", ph === "waiting_approval");
      els.headerPhasePill.classList.toggle("phase-streaming", ph === "streaming");
      renderPhaseTimersOnly();
    }
  }

  function getLlmKeyMeta(llm, provider) {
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

  function renderLlmKeyControls() {
    const busy = Boolean(inFlight.llmKey);
    if (els.llmKeySaveBtn) els.llmKeySaveBtn.disabled = busy;
    if (els.llmKeyClearBtn) els.llmKeyClearBtn.disabled = busy;
    if (els.llmApiKeyInput) els.llmApiKeyInput.disabled = busy;
  }

  function getModelOptionsFor(provider, baseUrl) {
    const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.ollama;
    const cacheKey = `${provider}|${baseUrl}`;
    const cached = modelsCache.get(cacheKey);
    const list = [];
    const seen = new Set();

    const addItem = (val) => {
      const s = String(val || "").trim();
      if (!s || seen.has(s)) return;
      seen.add(s);
      list.push(s);
    };

    if (cached && Array.isArray(cached.models) && cached.models.length > 0) {
      cached.models.forEach(addItem);
    } else {
      meta.suggestedModels.forEach(addItem);
    }

    if (provider === "ollama") {
      addItem(state.health.ollama?.model);
    }
    return { models: list, fromServer: Boolean(cached) };
  }

  function renderModelDatalist() {
    const provider = normalizeProvider(draftFlags.provider);
    const baseUrl = String(draftFlags.base_url || "").trim();
    const { models, fromServer } = getModelOptionsFor(provider, baseUrl);
    const listKey = JSON.stringify([provider, baseUrl, ...models]);

    if (listKey !== lastRenderedModelListKey) {
      lastRenderedModelListKey = listKey;
      const opts = models.map((id) => {
        const opt = document.createElement("option");
        opt.value = id;
        return opt;
      });
      els.llmModelList.replaceChildren(...opts);
    }

    els.refreshModelsBtn.classList.toggle("is-spinning", Boolean(inFlight.models));
    els.refreshModelsBtn.disabled = Boolean(inFlight.models);

    if (inFlight.models) {
      els.llmModelHint.textContent = "Обновление списка моделей...";
    } else if (fromServer && models.length > 0) {
      els.llmModelHint.textContent = `Найдено моделей: ${models.length} (пусто — по умолчанию)`;
    } else {
      els.llmModelHint.textContent = "Оставьте пустым для модели по умолчанию";
    }
  }

  function isApparmorMissing(docker = state.health.docker) {
    return Boolean(
      docker &&
        docker.ok &&
        docker.image_exists &&
        docker.apparmor_enabled !== false &&
        !docker.apparmor_loaded
    );
  }

  function getApparmorBannerState() {
    const docker = state.health.docker || {};
    const dockerReady = Boolean(docker.ok && docker.image_exists);
    const apparmorEnabled = docker.apparmor_enabled !== false;
    const apparmorLoaded = apparmorEnabled && Boolean(docker.apparmor_loaded);
    const restrictUserns = Boolean(docker.apparmor_restrict_userns);
    const usernsDisabled = Boolean(docker.unprivileged_userns_disabled);
    const securityMode = normalizeSecurityMode(draftFlags.security);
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
    // securityMode === "seccomp"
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

  function renderApparmorBanner() {
    if (!els.apparmorBanner) return;
    const banner = getApparmorBannerState();
    const bannerKey = banner.stateTag || `${banner.apparmorLoaded}:${banner.securityMode}`;
    if (lastApparmorBannerKey !== null && lastApparmorBannerKey !== bannerKey) {
      apparmorBannerDismissed = false;
    }
    lastApparmorBannerKey = bannerKey;

    const shouldShow = banner.visible && !apparmorBannerDismissed;
    els.apparmorBanner.hidden = !shouldShow;
    els.apparmorBanner.classList.toggle("is-info", banner.variant === "info");
    els.apparmorBanner.classList.toggle("is-warn", banner.variant === "warn");
    els.apparmorBanner.setAttribute("role", banner.variant === "info" ? "status" : "alert");

    if (els.apparmorBannerTitle && banner.title) {
      els.apparmorBannerTitle.textContent = banner.title;
    }
    if (els.apparmorIconInfo) {
      els.apparmorIconInfo.hidden = banner.variant !== "info";
    }
    if (els.apparmorIconWarn) {
      els.apparmorIconWarn.hidden = banner.variant === "info";
    }
    if (els.apparmorBannerCmdRow) {
      els.apparmorBannerCmdRow.hidden = !banner.showCmd;
    }
    if (els.copyApparmorCmdBtn) {
      els.copyApparmorCmdBtn.classList.toggle("btn-amber", banner.variant === "warn");
      els.copyApparmorCmdBtn.classList.toggle("btn-secondary", banner.variant !== "warn");
    }
    if (els.recheckApparmorBtn) {
      els.recheckApparmorBtn.hidden = !banner.showRecheck;
    }
    if (els.switchUnconfinedBtn) {
      els.switchUnconfinedBtn.hidden = !banner.showSwitchUnconfined;
    }
    if (els.dismissApparmorBtn) {
      const dismissLabel =
        banner.variant === "info" ? "Скрыть уведомление" : "Скрыть предупреждение";
      els.dismissApparmorBtn.title = dismissLabel;
      els.dismissApparmorBtn.setAttribute("aria-label", dismissLabel);
    }
  }

  function renderHealth() {
    const { ollama, llm, caido, docker } = state.health;
    const provider = normalizeProvider(
      (llm && llm.provider) || state.session?.flags?.provider || "ollama"
    );
    const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.ollama;

    els.healthLlmTitle.textContent = meta.title;

    let llmState = "err";
    let llmBadgeCls = "badge-red";
    let llmBadgeText = provider === "ollama" ? "Недоступна" : "Недоступен";
    let llmModel = "—";
    let llmUrl = "";
    let llmDetail = "";

    if (provider === "ollama") {
      els.healthLlmPills.hidden = true;
      if (ollama.ok) {
        if (ollama.model_loaded) {
          llmState = "ok";
          llmBadgeCls = "badge-ok";
          llmBadgeText = "Модель загружена";
        } else if (ollama.model_installed) {
          llmState = "warn";
          llmBadgeCls = "badge-cyan";
          llmBadgeText = "Установлена (в ожидании)";
        } else {
          llmState = "err";
          llmBadgeCls = "badge-red";
          llmBadgeText = "Модель не найдена";
        }
      } else if (llm && llm.ok) {
        llmState = "ok";
        llmBadgeCls = "badge-ok";
        llmBadgeText = "Готов";
      }
      llmModel = (llm && llm.model) || ollama.model || "—";
      llmUrl = (llm && llm.url) || ollama.url || "";
      llmDetail = (llm && llm.detail) || ollama.detail || llmUrl || "";
    } else {
      const keyMeta = getLlmKeyMeta(llm, provider);
      els.healthLlmPills.hidden = false;
      els.healthLlmKey.className = keyMeta.pillCls;
      els.healthLlmKey.textContent = keyMeta.label;

      if (provider === "aimlapi" && !keyMeta.isSet) {
        llmState = "warn";
        llmBadgeCls = "badge-amber";
        llmBadgeText = "Ключ не задан";
      } else if (llm && llm.ok) {
        llmState = "ok";
        llmBadgeCls = "badge-ok";
        llmBadgeText = "Готов";
      } else {
        llmState = "err";
        llmBadgeCls = "badge-red";
        llmBadgeText = "Недоступен";
      }

      llmModel =
        (llm && llm.model) ||
        state.session?.flags?.model ||
        (provider === "aimlapi" ? meta.defaultModel : "—");
      llmUrl =
        (llm && llm.url) ||
        state.session?.flags?.base_url ||
        meta.defaultBaseUrl;
      llmDetail = (llm && llm.detail) || llmUrl || "";
    }

    els.healthOllama.dataset.state = llmState;
    els.healthOllamaBadge.className = `badge ${llmBadgeCls}`;
    els.healthOllamaBadge.textContent = llmBadgeText;
    els.healthOllamaModel.textContent = llmModel;
    els.healthOllamaModel.title = llmUrl ? `${llmModel} (${llmUrl})` : llmModel;
    els.healthOllamaDetail.textContent = llmDetail;

    // Caido
    let caidoState = caido.ok ? (caido.token_exists ? "ok" : "warn") : "err";
    els.healthCaido.dataset.state = caidoState;
    els.healthCaidoBadge.className = `badge ${caido.ok ? "badge-ok" : "badge-neutral"}`;
    els.healthCaidoBadge.textContent = caido.ok ? "В сети" : "Не запущен";

    els.healthCaidoToken.className = `mini-pill ${caido.token_exists ? "is-ok" : "is-warn"}`;
    els.healthCaidoToken.textContent = caido.token_exists ? "Токен: есть" : "Токен: нет";

    els.healthCaidoCert.className = `mini-pill ${caido.cert_exists ? "is-ok" : ""}`;
    els.healthCaidoCert.textContent = caido.cert_exists ? "caido.crt: есть" : "caido.crt: нет";

    els.healthCaidoDetail.textContent = caido.detail || caido.url || "";

    // Docker
    let dockerState = "ok";
    let dockerBadgeCls = "badge-ok";
    let dockerBadgeText = "Готов";
    if (docker.building) {
      dockerState = "warn";
      dockerBadgeCls = "badge-cyan";
      dockerBadgeText = "Сборка...";
    } else if (!docker.image_exists) {
      dockerState = "err";
      dockerBadgeCls = "badge-red";
      dockerBadgeText = "Образ отсутствует";
    } else if (docker.image_stale) {
      dockerState = "warn";
      dockerBadgeCls = "badge-amber";
      dockerBadgeText = "Образ устарел";
    } else if (!docker.ok) {
      dockerState = "err";
      dockerBadgeCls = "badge-red";
      dockerBadgeText = "Ошибка Docker";
    }

    els.healthDocker.dataset.state = dockerState;
    els.healthDockerBadge.className = `badge ${dockerBadgeCls}`;
    els.healthDockerBadge.textContent = dockerBadgeText;
    els.healthDockerImage.textContent = docker.image || "qwen-caido:1";
    const apparmorEnabled = docker.apparmor_enabled !== false;
    const apparmorLoaded = apparmorEnabled && Boolean(docker.apparmor_loaded);
    const restrictUserns = Boolean(docker.apparmor_restrict_userns);
    const usernsDisabled = Boolean(docker.unprivileged_userns_disabled);
    const apparmorMissing = isApparmorMissing(docker);
    els.healthDockerApparmor.className = apparmorLoaded
      ? "mini-pill is-ok"
      : usernsDisabled || (apparmorMissing && restrictUserns)
        ? "mini-pill is-warn"
        : !apparmorEnabled || apparmorMissing
          ? "mini-pill is-info"
          : "mini-pill";
    els.healthDockerApparmor.textContent = apparmorLoaded
      ? "AppArmor: загружен"
      : usernsDisabled
        ? "userns отключён"
        : !apparmorEnabled
          ? "browser-seccomp (без AppArmor)"
          : apparmorMissing && restrictUserns
            ? "нужен AppArmor (userns)"
            : apparmorMissing
              ? "browser-seccomp (без sudo)"
              : "browser-seccomp";
    els.healthDockerDetail.textContent = docker.detail || "";
    renderApparmorBanner();

    const building = Boolean(docker.building || inFlight.build);
    els.buildImageBtn.disabled = building;
    els.buildImageBtn.classList.toggle("btn-amber", !building && (!docker.image_exists || docker.image_stale));
    els.buildImageBtn.classList.toggle("btn-secondary", building || (docker.image_exists && !docker.image_stale));
    els.buildImageBtnText.textContent = building
      ? "Сборка образа..."
      : !docker.image_exists
        ? "Собрать образ"
        : docker.image_stale
          ? "Пересобрать (устарел)"
          : "Пересобрать образ";
  }

  function renderBypassControls() {
    const enabled = Boolean(draftFlags.bypass_permissions);
    const busy = Boolean(inFlight.bypass);

    if (els.flagBypass) {
      els.flagBypass.checked = enabled;
      els.flagBypass.disabled = busy;
    }
    if (els.flagBypassWarning) {
      els.flagBypassWarning.hidden = !enabled;
    }
    if (els.composerBypassBtn) {
      els.composerBypassBtn.disabled = busy;
      els.composerBypassBtn.classList.toggle("is-active", enabled);
      els.composerBypassBtn.setAttribute("aria-pressed", enabled ? "true" : "false");
      els.composerBypassBtn.title = enabled
        ? "Bypass Permissions: ВКЛ — инструменты запускаются автоматически (нажмите, чтобы выключить)"
        : "Bypass Permissions: ВЫКЛ — каждый инструмент требует подтверждения [y/N] (нажмите, чтобы включить)";
      els.composerBypassBtn.setAttribute(
        "aria-label",
        enabled
          ? "Bypass: ВКЛ — выключить авто-подтверждение инструментов"
          : "Bypass: ВЫКЛ — включить авто-подтверждение инструментов"
      );
    }
    if (els.composerBypassText) {
      els.composerBypassText.textContent = enabled ? "Bypass: ВКЛ" : "Bypass: ВЫКЛ";
    }
  }

  function getSecurityHint(securityMode, dockerHealth) {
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
        return {
          text: "активен AppArmor (qwen-browser + browser-seccomp)",
          cls: "is-ok",
        };
      }
      if (dockerReady && !apparmorEnabled) {
        return {
          text: "AppArmor на хосте не активен — используется browser-seccomp",
          cls: "is-info",
        };
      }
      if (dockerReady && restrictUserns) {
        return {
          text: "ядро ограничивает userns — загрузите профиль qwen-browser",
          cls: "is-warn",
        };
      }
      if (dockerReady) {
        return {
          text: "активен browser-seccomp без sudo (AppArmor unconfined)",
          cls: "is-info",
        };
      }
      return {
        text: "автовыбор (AppArmor / browser-seccomp)",
        cls: "",
      };
    }
    if (mode === "unconfined") {
      if (!apparmorEnabled) {
        return {
          text: "browser-seccomp (AppArmor на хосте не активен)",
          cls: "is-info",
        };
      }
      if (restrictUserns && !apparmorLoaded) {
        return {
          text: "browser-seccomp (на этом ядре userns может требовать qwen-browser)",
          cls: "is-warn",
        };
      }
      return {
        text: "browser-seccomp без sudo (AppArmor unconfined)",
        cls: "is-info",
      };
    }
    if (mode === "seccomp") {
      return {
        text: "строгий seccomp.json (блокирует Chromium sandbox)",
        cls: "is-warn",
      };
    }
    if (!apparmorEnabled) {
      return {
        text: "профиль AppArmor (AppArmor на хосте не активен)",
        cls: "is-warn",
      };
    }
    return {
      text: "профиль AppArmor qwen-browser",
      cls: apparmorLoaded ? "is-ok" : "is-warn",
    };
  }

  function renderFlags() {
    const provider = normalizeProvider(draftFlags.provider);
    const meta = LLM_PROVIDER_META[provider] || LLM_PROVIDER_META.ollama;

    if (els.flagProvider.value !== provider) {
      els.flagProvider.value = provider;
    }

    const modelVal = String(draftFlags.model ?? "");
    if (els.flagModel.value !== modelVal) {
      els.flagModel.value = modelVal;
    }
    els.flagModel.placeholder = meta.modelPlaceholder;

    const showCloudFields = provider !== "ollama";
    els.llmBaseUrlGroup.hidden = !showCloudFields;
    const baseUrlVal = String(draftFlags.base_url ?? "");
    if (els.flagBaseUrl.value !== baseUrlVal) {
      els.flagBaseUrl.value = baseUrlVal;
    }
    els.flagBaseUrl.placeholder = LLM_PROVIDER_META.aimlapi.defaultBaseUrl;

    els.llmKeySection.hidden = !showCloudFields;
    const keyMeta = getLlmKeyMeta(state.health.llm, provider);
    els.llmKeyStatus.className = keyMeta.badgeCls;
    els.llmKeyStatus.textContent = keyMeta.label;
    renderLlmKeyControls();
    renderModelDatalist();

    els.flagCaido.checked = Boolean(draftFlags.caido);
    els.flagNetwork.checked = Boolean(draftFlags.network);
    els.flagProxy.checked = Boolean(draftFlags.proxy);
    els.flagLogin.checked = Boolean(draftFlags.login);
    const securityMode = normalizeSecurityMode(draftFlags.security);
    if (els.flagSecurity.value !== securityMode) {
      els.flagSecurity.value = securityMode;
    }

    els.flagNetworkWarning.hidden = !draftFlags.network;
    els.flagCaidoTokenWarn.hidden = !(draftFlags.caido && !state.health.caido.token_exists);

    const secHint = getSecurityHint(securityMode, state.health.docker);
    els.securityEffectiveHint.textContent = secHint.text;
    els.securityEffectiveHint.classList.toggle("is-ok", secHint.cls === "is-ok");
    els.securityEffectiveHint.classList.toggle("is-info", secHint.cls === "is-info");
    els.securityEffectiveHint.classList.toggle("is-warn", secHint.cls === "is-warn");

    // Exclude bypass_permissions because it applies live without container restart
    const sf = state.session.flags;
    const isLlmDiff =
      provider !== normalizeProvider(sf.provider) ||
      modelVal.trim() !== String(sf.model || "").trim() ||
      baseUrlVal.trim() !== String(sf.base_url || "").trim();
    const isContainerDiff =
      Boolean(draftFlags.caido) !== Boolean(sf.caido) ||
      Boolean(draftFlags.network) !== Boolean(sf.network) ||
      Boolean(draftFlags.proxy) !== Boolean(sf.proxy) ||
      Boolean(draftFlags.login) !== Boolean(sf.login) ||
      securityMode !== normalizeSecurityMode(sf.security);
    const isRunning = state.session.status === "running";
    const isDiff = isLlmDiff || isContainerDiff;

    els.flagsDirtyBadge.hidden = !(isRunning && isDiff);
    if (els.llmRestartHint) {
      els.llmRestartHint.hidden = !(isRunning && isLlmDiff);
    }

    els.caidoLoginActiveDot.hidden = !state.caido_login.running;
    renderBypassControls();
    renderApparmorBanner();
  }

  function renderSessionAndBudget() {
    const st = state.session.status;
    const isRunning = st === "running";
    const isStarting = st === "starting";

    els.sessionStartBtn.disabled = isStarting || inFlight.start;
    els.sessionStartLabel.textContent = isStarting
      ? "Запуск..."
      : isRunning
        ? "Перезапустить"
        : "Запустить";

    els.sessionStopBtn.disabled = (st === "stopped" && !isStarting) || inFlight.stop;
    const canNewChat =
      ((isRunning && state.session.phase === "idle" && !state.pending_approval) ||
        (!isRunning && st !== "starting" && state.messages.length > 0)) &&
      !inFlight.newChat;
    els.chatNewBtn.disabled = !canNewChat;

    if (state.session.last_error) {
      els.sessionLastError.hidden = false;
      els.sessionLastError.textContent = state.session.last_error;
    } else {
      els.sessionLastError.hidden = true;
      els.sessionLastError.textContent = "";
    }

    const used = Math.max(0, Number(state.session.history_bytes) || 0);
    const limit = Math.max(1, Number(state.session.history_limit) || 22000);
    const pct = Math.min(100, Math.round((used / limit) * 100));

    els.contextBudgetPct.textContent = `${pct}%`;
    els.contextBudgetText.textContent = `${formatBytes(used)} / ${formatBytes(limit)} байт`;
    els.contextBudgetBar.setAttribute("aria-valuenow", String(pct));
    els.contextBudgetFill.style.width = `${pct}%`;

    els.contextBudgetFill.classList.remove("level-ok", "level-warn", "level-danger");
    if (pct >= 90) {
      els.contextBudgetFill.classList.add("level-danger");
    } else if (pct >= 75) {
      els.contextBudgetFill.classList.add("level-warn");
    } else {
      els.contextBudgetFill.classList.add("level-ok");
    }
  }

  function renderMcpTools() {
    const container = els.mcpToolsContainer;
    const servers = state.session.mcp_servers || {};
    let entries = Object.entries(servers).filter(([, list]) => Array.isArray(list) && list.length > 0);

    if (entries.length === 0 && state.session.tools.length > 0) {
      const grouped = { Shell: [], Caido: [], Playwright: [] };
      for (const tool of state.session.tools) {
        const cat = getToolCategory(tool);
        const key = cat.label === "MCP" ? "Прочие" : cat.label;
        if (!grouped[key]) grouped[key] = [];
        grouped[key].push(tool);
      }
      entries = Object.entries(grouped).filter(([, list]) => list.length > 0);
    }

    const preferredOrder = ["Shell", "Caido", "Playwright"];
    entries.sort(([a], [b]) => {
      const ia = preferredOrder.indexOf(a);
      const ib = preferredOrder.indexOf(b);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b);
    });

    const totalCount = entries.reduce((sum, [, list]) => sum + list.length, 0);
    els.toolsTotalBadge.textContent = String(totalCount);

    container.replaceChildren();
    if (entries.length === 0) {
      const p = document.createElement("p");
      p.className = "muted-empty";
      p.textContent = "Инструменты станут доступны после запуска сессии.";
      container.appendChild(p);
      return;
    }

    for (const [label, tools] of entries) {
      const group = document.createElement("div");
      group.className = "tool-group";

      const head = document.createElement("div");
      head.className = "tool-group-head";

      const badge = document.createElement("span");
      const low = label.toLowerCase();
      const cls =
        low === "shell"
          ? "cat-shell"
          : low === "caido"
            ? "cat-caido"
            : low === "playwright"
              ? "cat-playwright"
              : "cat-mcp";
      badge.className = `cat-badge ${cls}`;
      badge.textContent = label;

      const count = document.createElement("span");
      count.className = "count-badge";
      count.textContent = String(tools.length);

      head.append(badge, count);

      const chips = document.createElement("div");
      chips.className = "tool-chips";
      for (const name of tools) {
        const chip = document.createElement("code");
        chip.className = "tool-chip";
        chip.textContent = name;
        chips.appendChild(chip);
      }

      group.append(head, chips);
      container.appendChild(group);
    }
  }

  function renderScopeCard() {
    const content = state.scope.content || "";
    els.scopePreview.textContent = content.trim() ? content : "(файл SCOPE.md пуст)";
    const dirty = Boolean(state.scope.dirty_since_session);
    els.scopeDirtyBadge.hidden = !dirty;
    els.scopeApplyNewBtn.hidden = !(dirty && state.session.status === "running");
  }

  function renderPhaseBanner() {
    const st = state.session.status;
    const ph = state.session.phase;
    const active = st === "starting" || (st === "running" && ph !== "idle");
    els.phaseBanner.hidden = !active;
    if (!active) return;

    els.phaseBanner.classList.toggle("phase-waiting", ph === "waiting_approval");
    els.phaseBanner.classList.toggle("phase-streaming", ph === "streaming");
    if (st === "starting") {
      els.phaseBannerTitle.textContent = "Запуск контейнеров и MCP-серверов...";
      els.phaseBannerSub.textContent = "Подготовка Shell, Playwright и выбранных расширений";
    } else if (ph === "waiting_approval") {
      els.phaseBannerTitle.textContent = "Ожидает подтверждения...";
      els.phaseBannerSub.textContent = "Проверьте инструмент и параметры перед запуском";
    } else if (ph === "running_tool") {
      els.phaseBannerTitle.textContent = "Выполняет инструмент...";
      els.phaseBannerSub.textContent = "Ожидание результата выполнения MCP-команды";
    } else if (ph === "streaming") {
      els.phaseBannerTitle.textContent = "Генерация ответа...";
      els.phaseBannerSub.textContent = "Токены поступают в реальном времени";
    } else {
      const activeProvider = normalizeProvider(
        (state.health.llm && state.health.llm.provider) ||
          state.session?.flags?.provider ||
          "ollama"
      );
      els.phaseBannerTitle.textContent = "Думает...";
      els.phaseBannerSub.textContent =
        activeProvider === "aimlapi"
          ? "AI/ML API формирует ответ"
          : activeProvider === "openai"
            ? "OpenAI-compatible API формирует ответ"
            : "Локальная модель Qwen формирует ответ (может занять до минуты)";
    }
    renderPhaseTimersOnly();
  }

  function isScrolledNearBottom(el) {
    return el.scrollHeight - el.scrollTop - el.clientHeight < 90;
  }

  function scrollChatToBottom() {
    els.chatScroll.scrollTop = els.chatScroll.scrollHeight;
  }

  function buildMessageFingerprint(msg) {
    return JSON.stringify([
      msg.id,
      msg.role,
      msg.content,
      msg.name || "",
      msg.approved,
      Boolean(msg.auto_approved),
      msg.ts || "",
      Boolean(msg.streaming),
      msg.arguments || null,
      msg.tool_calls || null,
    ]);
  }

  function scheduleFrame(cb) {
    if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
      return window.requestAnimationFrame(cb);
    }
    return setTimeout(cb, 0);
  }

  function cancelFrame(id) {
    if (typeof window !== "undefined" && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(id);
      return;
    }
    clearTimeout(id);
  }

  function cancelScheduledStreamingFlush() {
    if (streamRafId !== null) {
      cancelFrame(streamRafId);
      streamRafId = null;
    }
    pendingStreamMessageIds.clear();
    pendingStreamForceScroll = false;
  }

  function createStreamingBadge() {
    const badge = document.createElement("span");
    badge.className = "streaming-badge";

    const dot = document.createElement("span");
    dot.className = "streaming-dot";
    dot.setAttribute("aria-hidden", "true");

    const label = document.createElement("span");
    label.textContent = "Печатает...";

    badge.append(dot, label);
    return badge;
  }

  function createStreamingCaret() {
    const caret = document.createElement("span");
    caret.className = "streaming-caret";
    caret.setAttribute("aria-hidden", "true");
    return caret;
  }

  function appendStreamingCaret(mdRoot) {
    const caret = createStreamingCaret();
    const last = mdRoot.lastElementChild;
    if (!last) {
      const p = document.createElement("p");
      p.className = "streaming-empty-line";
      p.appendChild(caret);
      mdRoot.appendChild(p);
      return;
    }

    const tag = last.tagName;
    if (tag === "P" || /^H[1-6]$/.test(tag)) {
      last.appendChild(caret);
      return;
    }
    if ((tag === "UL" || tag === "OL" || tag === "BLOCKQUOTE") && last.lastElementChild) {
      last.lastElementChild.appendChild(caret);
      return;
    }
    if (last.classList && last.classList.contains("md-code-block")) {
      const preCode = last.querySelector("pre > code");
      if (preCode) {
        preCode.appendChild(caret);
        return;
      }
    }
    mdRoot.appendChild(caret);
  }

  function renderAssistantBody(bodyContainer, content, isStreaming) {
    const text = String(content ?? "");
    const hasText = Boolean(text.trim());
    if (!hasText && !isStreaming) {
      bodyContainer.replaceChildren();
      bodyContainer.hidden = true;
      return;
    }

    const mdEl = hasText ? renderMarkdown(text) : document.createElement("div");
    if (!hasText) {
      mdEl.className = "md-body";
    }
    if (isStreaming) {
      appendStreamingCaret(mdEl);
    }
    bodyContainer.hidden = false;
    bodyContainer.replaceChildren(mdEl);
  }

  function renderAssistantToolCalls(toolCallsContainer, toolCalls) {
    if (!Array.isArray(toolCalls) || toolCalls.length === 0) {
      toolCallsContainer.replaceChildren();
      toolCallsContainer.hidden = true;
      return;
    }

    const pills = [];
    for (const tc of toolCalls) {
      const fn = tc?.function || tc;
      const callName = fn?.name || "tool";
      const pill = document.createElement("span");
      pill.className = "msg-tool-call-pill mono";
      pill.textContent = `Вызов инструмента: ${callName}`;
      pills.push(pill);
    }
    toolCallsContainer.hidden = false;
    toolCallsContainer.replaceChildren(...pills);
  }

  function updateAssistantCardNode(entry, msg, { bodyOnly = false } = {}) {
    const isStreaming = Boolean(msg.streaming);
    entry.card.classList.toggle("is-streaming", isStreaming);

    if (isStreaming) {
      if (!entry.streamingBadge) {
        entry.streamingBadge = createStreamingBadge();
      }
      if (entry.streamingBadge.parentNode !== entry.headLeft) {
        entry.headLeft.appendChild(entry.streamingBadge);
      }
    } else if (entry.streamingBadge && entry.streamingBadge.parentNode) {
      entry.streamingBadge.remove();
    }

    if (!bodyOnly) {
      entry.meta.textContent = formatTimestamp(msg.ts);
      renderAssistantToolCalls(entry.toolCallsContainer, msg.tool_calls);
    }
    renderAssistantBody(entry.bodyContainer, msg.content, isStreaming);
  }

  function createMessageEntry(msg) {
    const role = msg.role || "assistant";
    const row = document.createElement("div");
    row.className = `msg-row msg-${role}`;
    row.dataset.msgId = msg.id || "";

    if (role === "user") {
      const bubble = document.createElement("div");
      bubble.className = "msg-bubble-user";
      const textDiv = document.createElement("div");
      textDiv.className = "msg-user-text";
      textDiv.textContent = msg.content || "";
      bubble.appendChild(textDiv);

      const meta = document.createElement("div");
      meta.className = "msg-meta";
      meta.textContent = `Вы • ${formatTimestamp(msg.ts)}`;
      row.append(bubble, meta);
      return { node: row };
    }

    if (role === "error") {
      const card = document.createElement("article");
      card.className = "error-card";
      const head = document.createElement("div");
      head.className = "error-card-head";
      const title = document.createElement("span");
      title.textContent = "Ошибка выполнения";
      const ts = document.createElement("span");
      ts.className = "mono";
      ts.textContent = formatTimestamp(msg.ts);
      head.append(title, ts);

      const body = document.createElement("pre");
      body.className = "error-card-body mono";
      body.textContent = msg.content || "Неизвестная ошибка";
      card.append(head, body);
      row.appendChild(card);
      return { node: row };
    }

    if (role === "tool") {
      const card = document.createElement("article");
      card.className = "tool-card";
      const toolName = msg.name || "tool";
      const cat = getToolCategory(toolName);
      const argsObj = parseArguments(msg.arguments);
      const outputText = String(msg.content ?? "");

      const head = document.createElement("div");
      head.className = "tool-card-head";

      const titleGroup = document.createElement("div");
      titleGroup.className = "tool-card-title";

      const catBadge = document.createElement("span");
      catBadge.className = `cat-badge ${cat.cls}`;
      catBadge.textContent = cat.label;

      const nameEl = document.createElement("code");
      nameEl.className = "tool-name mono";
      nameEl.textContent = toolName;

      const previewText =
        argsObj.command || argsObj.url || argsObj.httpql || (Object.keys(argsObj).length ? JSON.stringify(argsObj) : "");
      titleGroup.append(catBadge, nameEl);
      if (previewText) {
        const prev = document.createElement("span");
        prev.className = "tool-arg-preview mono";
        prev.textContent = String(previewText);
        prev.title = String(previewText);
        titleGroup.appendChild(prev);
      }

      const rightGroup = document.createElement("div");
      rightGroup.className = "tool-card-right";

      const exitMatch = toolName === "bash" ? outputText.match(/^exit=(-?\d+)/m) : null;
      if (exitMatch) {
        const exitCode = Number(exitMatch[1]);
        const exitBadge = document.createElement("span");
        exitBadge.className = `badge ${exitCode === 0 ? "badge-ok" : "badge-amber"} mono`;
        exitBadge.textContent = `exit=${exitCode}`;
        rightGroup.appendChild(exitBadge);
      }

      const approvalBadge = document.createElement("span");
      if (msg.approved === false) {
        approvalBadge.className = "badge badge-red";
        approvalBadge.textContent = "Отклонено";
      } else if (msg.auto_approved === true) {
        approvalBadge.className = "badge badge-amber badge-bypass";
        approvalBadge.textContent = "Авто (Bypass)";
      } else {
        approvalBadge.className = "badge badge-ok";
        approvalBadge.textContent = "Разрешено";
      }
      rightGroup.appendChild(approvalBadge);

      if (msg.ts) {
        const tsEl = document.createElement("span");
        tsEl.className = "msg-meta mono";
        tsEl.textContent = formatTimestamp(msg.ts);
        rightGroup.appendChild(tsEl);
      }

      head.append(titleGroup, rightGroup);
      card.appendChild(head);

      const details = document.createElement("details");
      details.className = "tool-details";
      const lineCount = outputText ? outputText.split("\n").length : 0;
      const defaultOpen = msg.approved === false || (lineCount <= 6 && outputText.length <= 360);
      if (!toolOpenState.has(msg.id)) {
        toolOpenState.set(msg.id, defaultOpen);
      }
      details.open = Boolean(toolOpenState.get(msg.id));
      details.addEventListener("toggle", () => {
        if (msg.id) toolOpenState.set(msg.id, details.open);
      });

      const summary = document.createElement("summary");
      summary.textContent = `Результат выполнения (${lineCount} строк, ${outputText.length} симв.)`;
      details.appendChild(summary);

      const wrap = document.createElement("div");
      wrap.className = "tool-output-wrap";

      if (msg.arguments && Object.keys(argsObj).length > 0) {
        const argsPre = document.createElement("pre");
        argsPre.className = "tool-args-block mono";
        argsPre.textContent = JSON.stringify(argsObj, null, 2);
        wrap.appendChild(argsPre);
      }

      const bar = document.createElement("div");
      bar.className = "tool-output-bar";
      const lbl = document.createElement("span");
      lbl.textContent = "Вывод инструмента";
      const copyOutBtn = document.createElement("button");
      copyOutBtn.type = "button";
      copyOutBtn.className = "btn btn-ghost btn-xs";
      copyOutBtn.textContent = "Копировать вывод";
      copyOutBtn.addEventListener("click", () => copyText(outputText, copyOutBtn));
      bar.append(lbl, copyOutBtn);

      const outPre = document.createElement("pre");
      outPre.className = "tool-output-pre mono";
      outPre.textContent = outputText || "(пустой вывод)";

      wrap.append(bar, outPre);
      details.appendChild(wrap);
      card.appendChild(details);
      row.appendChild(card);
      return { node: row };
    }

    // Assistant message
    const card = document.createElement("article");
    card.className = "msg-card";

    const head = document.createElement("div");
    head.className = "msg-card-head";

    const headLeft = document.createElement("div");
    headLeft.className = "msg-card-head-left";

    const roleTag = document.createElement("span");
    roleTag.className = "msg-role-tag";
    roleTag.textContent = "Qwen";
    headLeft.appendChild(roleTag);

    const meta = document.createElement("span");
    meta.className = "msg-meta mono";

    head.append(headLeft, meta);

    const bodyContainer = document.createElement("div");
    bodyContainer.className = "msg-card-body";

    const toolCallsContainer = document.createElement("div");
    toolCallsContainer.className = "msg-tool-calls";

    card.append(head, bodyContainer, toolCallsContainer);
    row.appendChild(card);

    const entry = {
      node: row,
      card,
      headLeft,
      meta,
      bodyContainer,
      toolCallsContainer,
      streamingBadge: null,
    };
    updateAssistantCardNode(entry, msg);
    return entry;
  }

  function createMessageNode(msg) {
    return createMessageEntry(msg).node;
  }

  function scheduleStreamingFlush() {
    if (streamRafId !== null) return;
    streamRafId = scheduleFrame(() => {
      streamRafId = null;
      flushStreamingUpdates();
    });
  }

  function flushStreamingUpdates() {
    if (pendingStreamMessageIds.size === 0) return;
    const ids = Array.from(pendingStreamMessageIds);
    pendingStreamMessageIds.clear();
    const forceScroll = pendingStreamForceScroll;
    pendingStreamForceScroll = false;

    const wasNearBottom = forceScroll || isScrolledNearBottom(els.chatScroll);
    let didUpdate = false;

    if (state.messages.length > 0 && !els.emptyState.hidden) {
      els.emptyState.hidden = true;
      els.messagesList.hidden = false;
    }

    for (const id of ids) {
      const msg = state.messages.find((m) => m && String(m.id ?? "") === id);
      if (!msg || (msg.role && msg.role !== "assistant")) continue;

      const normalizedMsg = { ...msg, id };
      const fp = buildMessageFingerprint(normalizedMsg);
      const existing = renderedMessageCache.get(id);

      if (!existing || !existing.node.isConnected || !existing.card || !existing.bodyContainer) {
        const entry = createMessageEntry(normalizedMsg);
        if (existing && existing.node.isConnected) {
          existing.node.replaceWith(entry.node);
        } else {
          els.messagesList.appendChild(entry.node);
        }
        renderedMessageCache.set(id, { fp, ...entry });
        didUpdate = true;
      } else if (existing.fp !== fp) {
        updateAssistantCardNode(existing, normalizedMsg, { bodyOnly: true });
        existing.fp = fp;
        didUpdate = true;
      }
    }

    if (didUpdate && wasNearBottom) {
      scrollChatToBottom();
    }
  }

  function handleAssistantDelta(payload) {
    if (!payload || typeof payload !== "object") return;
    const msgId = payload.id === undefined || payload.id === null ? "" : String(payload.id);
    if (!msgId) return;

    const delta = payload.delta === undefined || payload.delta === null ? "" : String(payload.delta);
    let msg = state.messages.find((m) => m && String(m.id ?? "") === msgId);
    if (!msg) {
      msg = {
        id: msgId,
        role: "assistant",
        content: "",
        tool_calls: [],
        streaming: true,
        ts: new Date().toISOString(),
      };
      state.messages.push(msg);
    }

    msg.role = msg.role || "assistant";
    msg.content = `${msg.content || ""}${delta}`;
    msg.streaming = true;

    const prevPhase = state.session.phase;
    state.session.phase = "streaming";
    if (prevPhase !== "streaming") {
      updatePhaseTimerTracking();
      renderHeader();
      renderPhaseBanner();
      renderComposer();
      renderSessionAndBudget();
    }

    if (!els.emptyState.hidden) {
      els.emptyState.hidden = true;
      els.messagesList.hidden = false;
      pendingStreamForceScroll = true;
    }

    pendingStreamMessageIds.add(msgId);
    scheduleStreamingFlush();
  }

  function renderMessages() {
    const msgs = state.messages;
    const hasMessages = msgs.length > 0;

    els.emptyState.hidden = hasMessages;
    els.messagesList.hidden = !hasMessages;

    if (!hasMessages) {
      const st = state.session.status;
      const imgMissing = !state.health.docker.image_exists;
      els.emptyStartBtn.hidden = st === "running";
      els.emptyStartBtn.disabled = st === "starting" || inFlight.start;
      els.emptyStartBtn.querySelector("span").textContent =
        st === "starting" ? "Запуск сессии..." : "Запустить сессию";
      els.emptyBuildBtn.hidden = !imgMissing;
      els.emptyBuildBtn.disabled = Boolean(state.health.docker.building || inFlight.build);
      els.emptyPrompts.hidden = st !== "running";
      els.emptyStatusHint.textContent =
        st === "running"
          ? "Сессия активна. Выберите готовый сценарий или введите запрос ниже."
          : st === "starting"
            ? "Идёт запуск Docker-контейнеров и инициализация MCP-серверов..."
            : imgMissing
              ? "Docker-образ qwen-caido:1 ещё не собран. Соберите образ и запустите сессию."
              : "Сессия остановлена. Проверьте параметры слева и запустите контейнерную среду.";

      if (els.messagesList.childElementCount > 0 || renderedMessageCache.size > 0) {
        els.messagesList.replaceChildren();
        renderedMessageCache.clear();
      }
      return;
    }

    const wasNearBottom = isScrolledNearBottom(els.chatScroll);
    const seenIds = new Set();
    let changedOrAdded = false;

    msgs.forEach((msg, index) => {
      const id = msg.id != null && msg.id !== "" ? String(msg.id) : `idx_${index}`;
      seenIds.add(id);
      const fp = buildMessageFingerprint({ ...msg, id });
      const existing = renderedMessageCache.get(id);

      if (!existing || existing.fp !== fp) {
        if (
          existing &&
          existing.node.isConnected &&
          existing.card &&
          existing.bodyContainer &&
          (msg.role || "assistant") === "assistant"
        ) {
          updateAssistantCardNode(existing, { ...msg, id });
          existing.fp = fp;
        } else {
          const entry = createMessageEntry({ ...msg, id });
          if (existing && existing.node.isConnected) {
            existing.node.replaceWith(entry.node);
          } else {
            els.messagesList.appendChild(entry.node);
          }
          renderedMessageCache.set(id, { fp, ...entry });
        }
        changedOrAdded = true;
      }
    });

    for (const [id, entry] of renderedMessageCache.entries()) {
      if (!seenIds.has(id)) {
        if (entry.node.isConnected) entry.node.remove();
        renderedMessageCache.delete(id);
      }
    }

    if (changedOrAdded && wasNearBottom) {
      scrollChatToBottom();
    }
  }

  function renderApprovalDock() {
    const pending = state.pending_approval;
    els.approvalDock.hidden = !pending;
    if (!pending) return;

    const cat = getToolCategory(pending.name);
    els.approvalCategoryBadge.className = `cat-badge ${cat.cls}`;
    els.approvalCategoryBadge.textContent = cat.label;
    els.approvalToolName.textContent = pending.name || "tool";

    const showNetWarn = cat.id === "shell" && Boolean(state.session.flags.network);
    els.approvalNetworkWarn.hidden = !showNetWarn;

    const argsObj = parseArguments(pending.arguments);
    els.approvalHighlights.replaceChildren();

    const highlightSpecs = [
      { key: "command", label: "Команда Bash", cls: "is-command" },
      { key: "url", label: "URL", cls: "is-url" },
      { key: "httpql", label: "Фильтр HTTPQL", cls: "is-httpql" },
      { key: "raw", label: "Сырой HTTP-запрос", cls: "is-httpql" },
      { key: "function", label: "JS-выражение", cls: "is-url" },
    ];

    let hasHighlight = false;
    for (const spec of highlightSpecs) {
      if (argsObj[spec.key] !== undefined && argsObj[spec.key] !== null && argsObj[spec.key] !== "") {
        hasHighlight = true;
        const box = document.createElement("div");
        box.className = `highlight-box ${spec.cls}`;
        const lbl = document.createElement("span");
        lbl.className = "highlight-label";
        lbl.textContent = spec.label;
        const pre = document.createElement("pre");
        pre.className = "highlight-value mono";
        pre.textContent =
          typeof argsObj[spec.key] === "string"
            ? argsObj[spec.key]
            : JSON.stringify(argsObj[spec.key], null, 2);
        box.append(lbl, pre);
        els.approvalHighlights.appendChild(box);
      }
    }

    els.approvalHighlights.hidden = !hasHighlight;
    els.approvalArgsJson.textContent = JSON.stringify(argsObj, null, 2);
    if (!hasHighlight) {
      els.approvalJsonDetails.open = true;
    }

    const locked = approvalSubmittingId === pending.id;
    els.approveYesBtn.disabled = locked;
    els.approveNoBtn.disabled = locked;
  }

  function renderComposer() {
    const st = state.session.status;
    const ph = state.session.phase;
    const canSend = st === "running" && ph === "idle" && !state.pending_approval && !inFlight.prompt;

    els.composerSendBtn.disabled = !canSend;
    els.composerNewBtn.disabled = !(
      ((st === "running" && ph === "idle" && !state.pending_approval) ||
        (st !== "running" && st !== "starting" && state.messages.length > 0)) &&
      !inFlight.newChat
    );

    if (st !== "running") {
      els.composerInput.placeholder =
        st === "starting"
          ? "Сессия запускается, подождите..."
          : "Запустите сессию в боковой панели, чтобы начать работу";
    } else if (state.pending_approval || ph === "waiting_approval") {
      els.composerInput.placeholder = "Подтвердите или отклоните запуск инструмента выше (Y / N)...";
    } else if (ph === "streaming") {
      els.composerInput.placeholder = "Qwen генерирует ответ... Можно подготовить следующий запрос";
    } else if (ph !== "idle") {
      els.composerInput.placeholder = "Qwen выполняет задачу... Можно подготовить следующий запрос";
    } else {
      els.composerInput.placeholder =
        "Введите задачу для Qwen... (Enter — отправить, Shift+Enter — новая строка, /new — новый чат)";
    }
    renderBypassControls();
  }

  function renderLogsBadge() {
    const show = unreadLogsCount > 0;
    els.logsBadge.hidden = !show;
    if (show) {
      els.logsBadge.textContent = unreadLogsCount > 99 ? "99+" : String(unreadLogsCount);
    }
  }

  function renderLogEntries(targetEl, items, autoScroll) {
    targetEl.replaceChildren();
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "muted-empty";
      empty.textContent = "Записей пока нет.";
      targetEl.appendChild(empty);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const entry of items) {
      const line = document.createElement("div");
      line.className = "log-line";

      const ts = document.createElement("span");
      ts.className = "log-ts";
      ts.textContent = formatTimestamp(entry.ts);

      const src = document.createElement("span");
      src.className = "log-src";
      src.textContent = `[${entry.source || "log"}]`;

      const txt = document.createElement("span");
      txt.className = "log-text";
      txt.textContent = entry.text || "";

      line.append(ts, src, txt);
      frag.appendChild(line);
    }
    targetEl.appendChild(frag);
    if (autoScroll) {
      targetEl.scrollTop = targetEl.scrollHeight;
    }
  }

  function renderLogsModal() {
    const building = Boolean(state.health.docker.building);
    els.logsBuildStatus.textContent = building
      ? "Идёт сборка Docker-образа qwen-caido:1..."
      : "Поток событий контейнеров, сборки Docker и сервера";

    const sources = new Set(["all"]);
    for (const entry of state.logs) {
      if (entry?.source) sources.add(entry.source);
    }
    if (!sources.has(activeLogFilter)) activeLogFilter = "all";

    els.logsFilterBar.replaceChildren();
    for (const src of sources) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `filter-tab ${activeLogFilter === src ? "is-active" : ""}`;
      btn.textContent = src === "all" ? "Все" : src;
      btn.addEventListener("click", () => {
        activeLogFilter = src;
        lastRenderedLogCount = -1;
        renderLogsModal();
      });
      els.logsFilterBar.appendChild(btn);
    }

    const filtered =
      activeLogFilter === "all"
        ? state.logs
        : state.logs.filter((l) => (l.source || "server") === activeLogFilter);

    renderLogEntries(els.logsStream, filtered, els.logsAutoscroll.checked);
    lastRenderedLogCount = state.logs.length;
  }

  function renderCaidoLoginLogs() {
    const caidoLogs = state.logs.filter((l) => {
      const src = String(l.source || "").toLowerCase();
      return src.includes("caido");
    });
    const toShow = caidoLogs.length > 0 ? caidoLogs : state.logs.slice(-40);
    renderLogEntries(els.caidoLoginLogs, toShow, true);
  }

  function renderCaidoLoginModal() {
    const tokenExists = Boolean(state.health.caido.token_exists);
    const cl = state.caido_login || { running: false, url: null, code: null };

    els.caidoModalTokenBadge.className = `badge ${tokenExists ? "badge-ok" : "badge-amber"}`;
    els.caidoModalTokenBadge.textContent = tokenExists ? "Токен: сохранён" : "Токен: не найден";

    els.caidoModalRunningBadge.className = `badge ${cl.running ? "badge-cyan" : "badge-neutral"}`;
    els.caidoModalRunningBadge.textContent = cl.running ? "Идёт авторизация..." : "Процесс остановлен";

    els.caidoLoginStartBtn.hidden = Boolean(cl.running);
    els.caidoLoginStartBtn.disabled = Boolean(cl.running || inFlight.caidoStart);
    els.caidoLoginStopBtn.hidden = !cl.running;
    els.caidoLoginStopBtn.disabled = Boolean(!cl.running || inFlight.caidoStop);

    const hasUrl = Boolean(cl.url);
    const hasCode = Boolean(cl.code);
    els.caidoAuthBox.hidden = !(hasUrl || hasCode);

    els.caidoUrlRow.hidden = !hasUrl;
    if (hasUrl) {
      if (isSafeHttpUrl(cl.url)) {
        els.caidoAuthUrl.hidden = false;
        els.caidoAuthUrlText.hidden = true;
        els.caidoAuthUrl.href = cl.url.trim();
        els.caidoAuthUrl.textContent = cl.url;
      } else {
        els.caidoAuthUrl.hidden = true;
        els.caidoAuthUrlText.hidden = false;
        els.caidoAuthUrlText.textContent = cl.url;
      }
    }

    els.caidoCodeRow.hidden = !hasCode;
    if (hasCode) {
      els.caidoAuthCode.textContent = cl.code;
    }

    renderCaidoLoginLogs();
  }

  /* ---------------- Actions ---------------- */

  function collectFlagsPayload() {
    return {
      provider: normalizeProvider(draftFlags.provider),
      model: String(draftFlags.model || "").trim(),
      base_url: String(draftFlags.base_url || "").trim(),
      caido: Boolean(draftFlags.caido),
      network: Boolean(draftFlags.network),
      proxy: Boolean(draftFlags.proxy),
      login: Boolean(draftFlags.login),
      security: normalizeSecurityMode(draftFlags.security),
      bypass_permissions: Boolean(draftFlags.bypass_permissions),
    };
  }

  function dedupeModelList(rawModels) {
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

  async function handleRefreshModels({ quiet = false } = {}) {
    const provider = normalizeProvider(draftFlags.provider);
    const baseUrl = String(draftFlags.base_url || "").trim();
    const cacheKey = `${provider}|${baseUrl}`;
    const reqSeq = ++modelsFetchSeq;

    inFlight.models = true;
    renderModelDatalist();

    try {
      const qs = new URLSearchParams({ provider });
      if (baseUrl) qs.set("base_url", baseUrl);
      const data = await apiGet(`/api/llm/models?${qs.toString()}`);
      if (reqSeq !== modelsFetchSeq) return;

      const deduped = dedupeModelList(data?.models);
      if (deduped.length > 0 || data?.ok) {
        modelsCache.set(cacheKey, { models: deduped, ok: Boolean(data?.ok) });
      }
      if (!quiet) {
        if (data && data.ok === false) {
          showToast(
            `Не удалось получить список моделей: ${data.error || "ошибка сервера"}`,
            "amber"
          );
        } else {
          showToast(`Загружено моделей: ${deduped.length}`, "ok");
        }
      }
    } catch (err) {
      if (reqSeq !== modelsFetchSeq) return;
      const fallback = dedupeModelList(err?.data?.models);
      if (fallback.length > 0 && !modelsCache.has(cacheKey)) {
        modelsCache.set(cacheKey, { models: fallback, ok: false });
      }
      if (!quiet) {
        showToast(`Ошибка загрузки списка моделей: ${err.message}`, "error");
      }
    } finally {
      if (reqSeq === modelsFetchSeq) {
        inFlight.models = false;
        renderModelDatalist();
      }
    }
  }

  async function handleLlmKeySave() {
    if (inFlight.llmKey) return;
    const raw = els.llmApiKeyInput.value;
    const key = String(raw || "").trim();
    // Immediately clear input so secret never remains in the DOM
    els.llmApiKeyInput.value = "";
    if (!key) {
      showToast("Введите API-ключ или нажмите «Сбросить».", "amber");
      return;
    }

    inFlight.llmKey = true;
    renderLlmKeyControls();
    try {
      await apiPost("/api/llm/key", { api_key: key });
      showToast("API-ключ сохранён в памяти сервера.", "ok");
      if (normalizeProvider(draftFlags.provider) !== "ollama") {
        handleRefreshModels({ quiet: true });
      }
    } catch (err) {
      showToast(`Ошибка сохранения API-ключа: ${err.message}`, "error");
    } finally {
      inFlight.llmKey = false;
      renderLlmKeyControls();
    }
  }

  async function handleLlmKeyClear() {
    if (inFlight.llmKey) return;
    els.llmApiKeyInput.value = "";
    inFlight.llmKey = true;
    renderLlmKeyControls();
    try {
      await apiPost("/api/llm/key", { api_key: "" });
      showToast("API-ключ сессии сброшен.", "ok");
    } catch (err) {
      showToast(`Ошибка сброса API-ключа: ${err.message}`, "error");
    } finally {
      inFlight.llmKey = false;
      renderLlmKeyControls();
    }
  }

  async function handleBypassToggle(nextEnabled) {
    const target = Boolean(nextEnabled);
    if (state.session.status !== "running") {
      draftFlags.bypass_permissions = target;
      flagsDirty = true;
      renderFlags();
      return;
    }
    if (inFlight.bypass) {
      renderBypassControls();
      return;
    }

    const prevValue = Boolean(draftFlags.bypass_permissions);
    inFlight.bypass = true;
    draftFlags.bypass_permissions = target;
    renderBypassControls();

    try {
      const data = await apiPost("/api/session/bypass", { enabled: target });
      if (data && data.session && data.health) {
        draftFlags.bypass_permissions = Boolean(state.session.flags.bypass_permissions);
      } else {
        state.session.flags.bypass_permissions = target;
        draftFlags.bypass_permissions = target;
      }
      showToast(
        target
          ? "Bypass Permissions включён: инструменты выполняются автоматически."
          : "Bypass Permissions выключен: требуется подтверждение каждого инструмента.",
        target ? "amber" : "ok"
      );
    } catch (err) {
      draftFlags.bypass_permissions = prevValue;
      showToast(`Не удалось переключить Bypass: ${err.message}`, "error");
    } finally {
      inFlight.bypass = false;
      renderFlags();
    }
  }

  async function handleSessionStart() {
    if (inFlight.start) return;
    inFlight.start = true;
    renderSessionAndBudget();
    try {
      await apiPost("/api/session/start", collectFlagsPayload());
      flagsDirty = false;
      closeMobileSidebar();
    } catch (err) {
      showToast(`Не удалось запустить сессию: ${err.message}`, "error");
    } finally {
      inFlight.start = false;
      renderSessionAndBudget();
    }
  }

  async function handleSessionStop() {
    if (inFlight.stop) return;
    inFlight.stop = true;
    renderSessionAndBudget();
    try {
      await apiPost("/api/session/stop", {});
    } catch (err) {
      showToast(`Не удалось остановить сессию: ${err.message}`, "error");
    } finally {
      inFlight.stop = false;
      renderSessionAndBudget();
    }
  }

  async function handleNewChat() {
    if (inFlight.newChat) return;
    inFlight.newChat = true;
    renderSessionAndBudget();
    renderComposer();
    try {
      await apiPost("/api/chat/new", {});
      showToast("История чата очищена, SCOPE.md перечитан.", "ok");
    } catch (err) {
      showToast(`Ошибка сброса чата: ${err.message}`, "error");
    } finally {
      inFlight.newChat = false;
      renderSessionAndBudget();
      renderComposer();
    }
  }

  async function handleRefreshHealth() {
    if (inFlight.refresh) return;
    inFlight.refresh = true;
    els.refreshHealthBtn.classList.add("is-spinning");
    els.refreshHealthBtn.disabled = true;
    if (els.recheckApparmorBtn) {
      els.recheckApparmorBtn.disabled = true;
    }
    try {
      await apiPost("/api/health/refresh", {});
    } catch (err) {
      showToast(`Ошибка проверки сервисов: ${err.message}`, "error");
    } finally {
      inFlight.refresh = false;
      els.refreshHealthBtn.classList.remove("is-spinning");
      els.refreshHealthBtn.disabled = false;
      if (els.recheckApparmorBtn) {
        els.recheckApparmorBtn.disabled = false;
      }
    }
  }

  async function handleBuildImage() {
    if (inFlight.build || state.health.docker.building) return;
    inFlight.build = true;
    renderHealth();
    try {
      await apiPost("/api/build", {});
      openModal(els.logsModal);
      showToast("Запущена сборка Docker-образа qwen-caido:1", "ok");
    } catch (err) {
      showToast(`Ошибка запуска сборки: ${err.message}`, "error");
    } finally {
      inFlight.build = false;
      renderHealth();
    }
  }

  async function submitApproval(allow) {
    const pending = state.pending_approval;
    if (!pending) return;
    if (approvalSubmittingId === pending.id) return;

    const approvalId = pending.id;
    approvalSubmittingId = approvalId;
    renderApprovalDock();

    try {
      await apiPost("/api/chat/approve", { id: approvalId, allow: Boolean(allow) });
    } catch (err) {
      approvalSubmittingId = null;
      renderApprovalDock();
      showToast(`Ошибка подтверждения инструмента: ${err.message}`, "error");
    }
  }

  async function handleComposerSubmit() {
    const raw = els.composerInput.value;
    const trimmed = raw.trim();
    if (!trimmed) return;

    if (trimmed === "/new") {
      els.composerInput.value = "";
      autoResizeComposer();
      await handleNewChat();
      return;
    }

    if (state.session.status !== "running") {
      showToast("Сначала запустите сессию.", "error");
      return;
    }
    if (state.pending_approval || state.session.phase !== "idle") {
      showToast("Дождитесь завершения текущего шага или подтвердите инструмент.", "error");
      return;
    }
    if (inFlight.prompt) return;

    inFlight.prompt = true;
    lastPromptSentAt = Date.now();
    renderComposer();
    try {
      await apiPost("/api/chat/prompt", { text: raw });
      els.composerInput.value = "";
      autoResizeComposer();
    } catch (err) {
      showToast(`Ошибка отправки сообщения: ${err.message}`, "error");
    } finally {
      inFlight.prompt = false;
      renderComposer();
    }
  }

  function updateScopeStats() {
    const text = els.scopeEditorTextarea.value || "";
    const bytes = new TextEncoder().encode(text).length;
    const lines = text ? text.split("\n").length : 0;
    els.scopeEditorStats.textContent = `${formatBytes(bytes)} байт • ${lines} строк`;
  }

  function openScopeModal() {
    els.scopeEditorTextarea.value = state.scope.content || "";
    updateScopeStats();
    openModal(els.scopeModal);
    els.scopeEditorTextarea.focus();
  }

  async function handleScopeSave() {
    if (inFlight.scopeSave) return;
    inFlight.scopeSave = true;
    els.scopeSaveBtn.disabled = true;
    try {
      await apiPost("/api/scope", { content: els.scopeEditorTextarea.value });
      closeModal(els.scopeModal);
      showToast("SCOPE.md сохранён.", "ok");
    } catch (err) {
      showToast(`Не удалось сохранить SCOPE.md: ${err.message}`, "error");
    } finally {
      inFlight.scopeSave = false;
      els.scopeSaveBtn.disabled = false;
    }
  }

  async function handleCaidoLoginStart() {
    if (inFlight.caidoStart) return;
    inFlight.caidoStart = true;
    renderCaidoLoginModal();
    try {
      await apiPost("/api/caido-login", {});
    } catch (err) {
      showToast(`Ошибка запуска авторизации Caido: ${err.message}`, "error");
    } finally {
      inFlight.caidoStart = false;
      renderCaidoLoginModal();
    }
  }

  async function handleCaidoLoginStop() {
    if (inFlight.caidoStop) return;
    inFlight.caidoStop = true;
    renderCaidoLoginModal();
    try {
      await apiPost("/api/caido-login/stop", {});
    } catch (err) {
      showToast(`Ошибка остановки авторизации Caido: ${err.message}`, "error");
    } finally {
      inFlight.caidoStop = false;
      renderCaidoLoginModal();
    }
  }

  function autoResizeComposer() {
    const ta = els.composerInput;
    ta.style.height = "auto";
    ta.style.height = `${Math.min(180, Math.max(24, ta.scrollHeight))}px`;
  }

  function openMobileSidebar() {
    els.sidebar.classList.add("is-open");
    els.sidebarBackdrop.hidden = false;
    els.sidebarToggleBtn.setAttribute("aria-expanded", "true");
  }

  function closeMobileSidebar() {
    els.sidebar.classList.remove("is-open");
    els.sidebarBackdrop.hidden = true;
    els.sidebarToggleBtn.setAttribute("aria-expanded", "false");
  }

  /* ---------------- Event Wiring ---------------- */

  function bindEvents() {
    els.themeToggleBtn.addEventListener("click", toggleTheme);
    els.sseIndicator.addEventListener("click", handleSseIndicatorClick);

    document.addEventListener("visibilitychange", () => {
      if (isPageUnloading) return;
      if (!document.hidden) {
        if (pollActive) {
          startPolling({ immediate: Date.now() - lastStateFetchAt >= 800 });
        }
        if ((sseStatus === "fallback" || sseStatus === "disconnected") && !sseSource) {
          clearSseRetryTimer();
          connectSSE({ silent: true });
        }
      } else if (pollActive) {
        scheduleNextPoll(POLL_INTERVAL_HIDDEN_MS);
      }
    });

    window.addEventListener("pagehide", teardownSseOnUnload);
    window.addEventListener("beforeunload", teardownSseOnUnload);
    window.addEventListener("pageshow", (ev) => {
      if (ev.persisted || isPageUnloading) {
        isPageUnloading = false;
        fetchState({ quiet: true });
        connectSSE({ silent: false });
      }
    });

    els.sidebarToggleBtn.addEventListener("click", openMobileSidebar);
    els.sidebarCloseBtn.addEventListener("click", closeMobileSidebar);
    els.sidebarBackdrop.addEventListener("click", closeMobileSidebar);

    els.refreshHealthBtn.addEventListener("click", handleRefreshHealth);
    if (els.copyApparmorCmdBtn && els.apparmorCmd) {
      els.copyApparmorCmdBtn.addEventListener("click", () => {
        copyText((els.apparmorCmd.textContent || "").trim(), els.copyApparmorCmdBtn);
      });
    }
    if (els.switchUnconfinedBtn) {
      els.switchUnconfinedBtn.addEventListener("click", () => {
        draftFlags = {
          ...draftFlags,
          security: "unconfined",
        };
        flagsDirty = true;
        renderFlags();
      });
    }
    if (els.recheckApparmorBtn) {
      els.recheckApparmorBtn.addEventListener("click", handleRefreshHealth);
    }
    if (els.dismissApparmorBtn) {
      els.dismissApparmorBtn.addEventListener("click", () => {
        apparmorBannerDismissed = true;
        renderApparmorBanner();
      });
    }
    els.buildImageBtn.addEventListener("click", handleBuildImage);
    els.emptyBuildBtn.addEventListener("click", handleBuildImage);

    const onFlagChange = () => {
      draftFlags = {
        ...draftFlags,
        provider: normalizeProvider(els.flagProvider.value),
        model: els.flagModel.value,
        base_url: els.flagBaseUrl.value,
        caido: els.flagCaido.checked,
        network: els.flagNetwork.checked,
        proxy: els.flagProxy.checked,
        login: els.flagLogin.checked,
        security: normalizeSecurityMode(els.flagSecurity.value),
      };
      flagsDirty = true;
      renderFlags();
    };
    els.flagProvider.addEventListener("change", () => {
      onFlagChange();
      handleRefreshModels({ quiet: true });
    });
    els.flagModel.addEventListener("input", onFlagChange);
    els.flagModel.addEventListener("change", onFlagChange);
    els.flagBaseUrl.addEventListener("input", onFlagChange);
    els.flagBaseUrl.addEventListener("change", onFlagChange);
    els.refreshModelsBtn.addEventListener("click", () => handleRefreshModels({ quiet: false }));
    els.llmKeySaveBtn.addEventListener("click", handleLlmKeySave);
    els.llmKeyClearBtn.addEventListener("click", handleLlmKeyClear);
    els.llmApiKeyInput.addEventListener("keydown", (ev) => {
      if (ev.isComposing) return;
      if (ev.key === "Enter") {
        ev.preventDefault();
        handleLlmKeySave();
      }
    });
    els.flagCaido.addEventListener("change", onFlagChange);
    els.flagNetwork.addEventListener("change", onFlagChange);
    els.flagProxy.addEventListener("change", onFlagChange);
    els.flagLogin.addEventListener("change", onFlagChange);
    els.flagSecurity.addEventListener("change", onFlagChange);
    els.flagBypass.addEventListener("change", () => {
      handleBypassToggle(els.flagBypass.checked);
    });
    els.composerBypassBtn.addEventListener("click", () => {
      handleBypassToggle(!Boolean(draftFlags.bypass_permissions));
    });

    els.sessionStartBtn.addEventListener("click", handleSessionStart);
    els.emptyStartBtn.addEventListener("click", handleSessionStart);
    els.sessionStopBtn.addEventListener("click", handleSessionStop);
    els.chatNewBtn.addEventListener("click", handleNewChat);
    els.composerNewBtn.addEventListener("click", handleNewChat);
    els.scopeApplyNewBtn.addEventListener("click", handleNewChat);

    els.editScopeBtn.addEventListener("click", openScopeModal);
    els.emptyScopeBtn.addEventListener("click", openScopeModal);
    els.scopeEditorTextarea.addEventListener("input", updateScopeStats);
    els.scopeSaveBtn.addEventListener("click", handleScopeSave);

    document.querySelectorAll(".scope-template-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.template;
        if (SCOPE_TEMPLATES[key] !== undefined) {
          els.scopeEditorTextarea.value = SCOPE_TEMPLATES[key];
          updateScopeStats();
          els.scopeEditorTextarea.focus();
        }
      });
    });

    document.querySelectorAll(".prompt-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        els.composerInput.value = btn.dataset.prompt || "";
        autoResizeComposer();
        els.composerInput.focus();
      });
    });

    const openCaidoModal = () => {
      openModal(els.caidoLoginModal);
    };
    els.openCaidoLoginBtn.addEventListener("click", openCaidoModal);
    els.inlineCaidoLoginBtn.addEventListener("click", openCaidoModal);

    els.caidoLoginStartBtn.addEventListener("click", handleCaidoLoginStart);
    els.caidoLoginStopBtn.addEventListener("click", handleCaidoLoginStop);
    els.caidoLoginRefreshBtn.addEventListener("click", handleRefreshHealth);
    els.caidoCopyUrlBtn.addEventListener("click", () =>
      copyText(state.caido_login.url || "", els.caidoCopyUrlBtn)
    );
    els.caidoCopyCodeBtn.addEventListener("click", () =>
      copyText(state.caido_login.code || "", els.caidoCopyCodeBtn)
    );

    els.openLogsBtn.addEventListener("click", () => openModal(els.logsModal));
    els.logsCopyBtn.addEventListener("click", () => {
      const filtered =
        activeLogFilter === "all"
          ? state.logs
          : state.logs.filter((l) => (l.source || "server") === activeLogFilter);
      const formatted = filtered
        .map((l) => `${formatTimestamp(l.ts)} [${l.source || "log"}] ${l.text || ""}`)
        .join("\n");
      copyText(formatted, els.logsCopyBtn);
    });

    // Modal close buttons & backdrop clicks
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = $(btn.dataset.closeModal);
        if (target) closeModal(target);
      });
    });
    [els.scopeModal, els.caidoLoginModal, els.logsModal].forEach((modal) => {
      modal.addEventListener("click", (ev) => {
        if (ev.target === modal) closeModal(modal);
      });
    });

    // Approval buttons
    els.approveYesBtn.addEventListener("click", () => submitApproval(true));
    els.approveNoBtn.addEventListener("click", () => submitApproval(false));

    // Composer input & submit
    els.composerForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      handleComposerSubmit();
    });
    els.composerInput.addEventListener("input", autoResizeComposer);
    els.composerInput.addEventListener("keydown", (ev) => {
      if (ev.isComposing) return;
      if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) {
        ev.preventDefault();
        handleComposerSubmit();
        return;
      }
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        handleComposerSubmit();
      }
    });

    // Global keyboard shortcuts
    document.addEventListener("keydown", (ev) => {
      if (ev.isComposing) return;

      // Close open modal or mobile drawer with Esc
      if (ev.key === "Escape") {
        if (!els.logsModal.hidden) {
          ev.preventDefault();
          closeModal(els.logsModal);
          return;
        }
        if (!els.caidoLoginModal.hidden) {
          ev.preventDefault();
          closeModal(els.caidoLoginModal);
          return;
        }
        if (!els.scopeModal.hidden) {
          ev.preventDefault();
          closeModal(els.scopeModal);
          return;
        }
        if (els.sidebar.classList.contains("is-open")) {
          ev.preventDefault();
          closeMobileSidebar();
          return;
        }
        if (isEditableTarget(ev.target)) {
          ev.target.blur();
          return;
        }
      }

      if (hasOpenModal()) return;
      if (!state.pending_approval) return;
      if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;
      if (isEditableTarget(ev.target)) return;

      const isApproveKey =
        ev.key === "y" || ev.key === "Y" || ev.code === "KeyY" || ev.key === "Enter";
      const isDenyKey =
        ev.key === "n" || ev.key === "N" || ev.code === "KeyN" || ev.key === "Escape";

      if (isApproveKey) {
        if (
          ev.key === "Enter" &&
          ev.target &&
          ev.target.tagName === "BUTTON" &&
          ev.target !== els.approveYesBtn
        ) {
          return;
        }
        const sinceAppeared = Date.now() - approvalAppearedAt;
        const sincePrompt = Date.now() - lastPromptSentAt;
        if (ev.key === "Enter" && (sinceAppeared < 350 || sincePrompt < 450)) {
          return;
        }
        if (sinceAppeared < 180) {
          return;
        }
        ev.preventDefault();
        submitApproval(true);
      } else if (isDenyKey) {
        ev.preventDefault();
        submitApproval(false);
      }
    });
  }

  /* ---------------- Boot ---------------- */

  function init() {
    initAuthToken();
    initTheme();
    bindEvents();
    renderAll();
    fetchState();
    connectSSE();
  }

  init();
})();
