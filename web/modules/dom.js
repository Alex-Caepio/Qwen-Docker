export function $(id) {
  return typeof document !== "undefined" ? document.getElementById(id) : null;
}

const ELEMENT_ID_MAP = {
  sidebarToggleBtn: "sidebar-toggle-btn",
  sidebarCloseBtn: "sidebar-close-btn",
  sidebarBackdrop: "sidebar-backdrop",
  sidebar: "sidebar",

  headerPhasePill: "header-phase-pill",
  headerPhaseLabel: "header-phase-label",
  headerPhaseTimer: "header-phase-timer",
  sessionStatusPill: "session-status-pill",
  sessionStatusText: "session-status-text",
  sseIndicator: "sse-indicator",
  openLogsBtn: "open-logs-btn",
  logsBadge: "logs-badge",
  themeToggleBtn: "theme-toggle-btn",

  refreshHealthBtn: "refresh-health-btn",
  healthOllama: "health-ollama",
  healthLlmTitle: "health-llm-title",
  healthOllamaBadge: "health-ollama-badge",
  healthOllamaModel: "health-ollama-model",
  healthLlmPills: "health-llm-pills",
  healthLlmKey: "health-llm-key",
  healthOllamaDetail: "health-ollama-detail",

  healthCaido: "health-caido",
  healthCaidoBadge: "health-caido-badge",
  healthCaidoToken: "health-caido-token",
  healthCaidoCert: "health-caido-cert",
  healthCaidoDetail: "health-caido-detail",

  healthDocker: "health-docker",
  healthDockerBadge: "health-docker-badge",
  healthDockerImage: "health-docker-image",
  healthDockerApparmor: "health-docker-apparmor",
  healthDockerDetail: "health-docker-detail",
  buildImageBtn: "build-image-btn",
  buildImageBtnText: "build-image-btn-text",

  flagProvider: "flag-provider",
  flagModel: "flag-model",
  llmModelList: "llm-model-list",
  refreshModelsBtn: "refresh-models-btn",
  llmModelHint: "llm-model-hint",
  llmBaseUrlGroup: "llm-base-url-group",
  flagBaseUrl: "flag-base-url",
  llmKeySection: "llm-key-section",
  llmKeyForm: "llm-key-form",
  llmKeyStatus: "llm-key-status",
  llmApiKeyInput: "llm-api-key-input",
  llmKeySaveBtn: "llm-key-save-btn",
  llmKeyClearBtn: "llm-key-clear-btn",
  llmRestartHint: "llm-restart-hint",

  flagsDirtyBadge: "flags-dirty-badge",
  flagCaido: "flag-caido",
  flagCaidoTokenWarn: "flag-caido-token-warn",
  inlineCaidoLoginBtn: "inline-caido-login-btn",
  flagNetwork: "flag-network",
  flagNetworkWarning: "flag-network-warning",
  flagProxy: "flag-proxy",
  flagLogin: "flag-login",
  flagBypass: "flag-bypass",
  flagBypassWarning: "flag-bypass-warning",
  flagSecurity: "flag-security",
  securityEffectiveHint: "security-effective-hint",
  openCaidoLoginBtn: "open-caido-login-btn",
  caidoLoginActiveDot: "caido-login-active-dot",

  sessionStartBtn: "session-start-btn",
  sessionStartLabel: "session-start-label",
  sessionStopBtn: "session-stop-btn",
  chatNewBtn: "chat-new-btn",
  sessionLastError: "session-last-error",
  contextBudgetPct: "context-budget-pct",
  contextBudgetBar: "context-budget-bar",
  contextBudgetFill: "context-budget-fill",
  contextBudgetText: "context-budget-text",

  toolsTotalBadge: "tools-total-badge",
  mcpToolsContainer: "mcp-tools-container",

  scopeDirtyBadge: "scope-dirty-badge",
  scopePreview: "scope-preview",
  editScopeBtn: "edit-scope-btn",
  scopeApplyNewBtn: "scope-apply-new-btn",

  phaseBanner: "phase-banner",
  phaseBannerTitle: "phase-banner-title",
  phaseBannerSub: "phase-banner-sub",
  phaseBannerTimer: "phase-banner-timer",

  apparmorBanner: "apparmor-banner",
  apparmorIconInfo: "apparmor-icon-info",
  apparmorIconWarn: "apparmor-icon-warn",
  apparmorBannerTitle: "apparmor-banner-title",
  apparmorBannerCmdRow: "apparmor-banner-cmd-row",
  apparmorCmd: "apparmor-cmd",
  copyApparmorCmdBtn: "copy-apparmor-cmd-btn",
  switchUnconfinedBtn: "switch-unconfined-btn",
  recheckApparmorBtn: "recheck-apparmor-btn",
  dismissApparmorBtn: "dismiss-apparmor-btn",

  chatScroll: "chat-scroll",
  emptyState: "empty-state",
  emptyStatusHint: "empty-status-hint",
  emptyStartBtn: "empty-start-btn",
  emptyBuildBtn: "empty-build-btn",
  emptyScopeBtn: "empty-scope-btn",
  emptyPrompts: "empty-prompts",
  messagesList: "messages-list",
  jumpToBottomBtn: "jump-to-bottom-btn",

  approvalDock: "approval-dock",
  approvalCategoryBadge: "approval-category-badge",
  approvalToolName: "approval-tool-name",
  approvalNetworkWarn: "approval-network-warn",
  approvalHighlights: "approval-highlights",
  approvalJsonDetails: "approval-json-details",
  approvalArgsJson: "approval-args-json",
  approveNoBtn: "approve-no-btn",
  approveYesBtn: "approve-yes-btn",

  composerForm: "composer-form",
  composerInput: "composer-input",
  composerBypassBtn: "composer-bypass-btn",
  composerBypassText: "composer-bypass-text",
  composerNewBtn: "composer-new-btn",
  composerSendBtn: "composer-send-btn",

  scopeModal: "scope-modal",
  scopeEditorTextarea: "scope-editor-textarea",
  scopeEditorStats: "scope-editor-stats",
  scopeSaveBtn: "scope-save-btn",

  caidoLoginModal: "caido-login-modal",
  caidoModalTokenBadge: "caido-modal-token-badge",
  caidoModalRunningBadge: "caido-modal-running-badge",
  caidoAuthBox: "caido-auth-box",
  caidoUrlRow: "caido-url-row",
  caidoAuthUrl: "caido-auth-url",
  caidoAuthUrlText: "caido-auth-url-text",
  caidoCopyUrlBtn: "caido-copy-url-btn",
  caidoCodeRow: "caido-code-row",
  caidoAuthCode: "caido-auth-code",
  caidoCopyCodeBtn: "caido-copy-code-btn",
  caidoLoginStartBtn: "caido-login-start-btn",
  caidoLoginStopBtn: "caido-login-stop-btn",
  caidoLoginRefreshBtn: "caido-login-refresh-btn",
  caidoLoginLogs: "caido-login-logs",

  logsModal: "logs-modal",
  logsBuildStatus: "logs-build-status",
  logsFilterBar: "logs-filter-bar",
  logsAutoscroll: "logs-autoscroll",
  logsCopyBtn: "logs-copy-btn",
  logsStream: "logs-stream",

  toastContainer: "toast-container",
  toastPolite: "toast-polite",
  toastAssertive: "toast-assertive",
};

export const els = {};

export function refreshEls() {
  for (const [key, id] of Object.entries(ELEMENT_ID_MAP)) {
    els[key] = $(id);
  }
  return els;
}

refreshEls();
