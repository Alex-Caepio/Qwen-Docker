import { els, refreshEls } from "./modules/dom.js";
import { initTheme } from "./modules/utils.js";
import { registerStateCallbacks, store, updatePhaseTimerTracking } from "./modules/state.js";
import {
  bindLifecycleEvents,
  ensureCookielessTabToken,
  getAuthToken,
  handleAuthFailure,
  initAuthToken,
  isCookielessMode,
  registerTransportCallbacks,
  requestAuthTokenFromTabs,
  setMemoryAuthToken,
  startInitialSync,
} from "./modules/transport.js";
import {
  cancelScheduledStreamingFlush,
  handleAssistantDelta,
  handleReasoningDelta,
  registerMessageCallbacks,
  renderMessages,
  scheduleStreamingFlush,
} from "./modules/messages.js";
import {
  appendLogToLogsModal,
  handleOverlayFocusTrap,
  initSidebarResponsiveness,
  renderLogsBadge,
  renderLogsModal,
} from "./modules/modals.js";
import { renderSessionsModal } from "./modules/sessions.js";
import {
  renderAll,
  renderApprovalDock,
  renderAuthBanner,
  renderComposer,
  renderFlags,
  renderHeader,
  renderHealth,
  renderMcpTools,
  renderPhaseBanner,
  renderPhaseTimersOnly,
  renderScopeCard,
  renderSessionAndBudget,
} from "./modules/views.js";
import {
  bindEvents,
  handleContinueTurn,
  handleRefreshModels,
  handleRetryPrompt,
} from "./modules/actions.js";
import {
  handleBrowserAuthFailure,
  handleBrowserPageHide,
  handleBrowserPageShow,
  initBrowserPane,
  renderBrowserPane,
} from "./modules/browser_pane.js";

export async function startInitialWorkbenchSync() {
  if (isCookielessMode() && !getAuthToken()) {
    let missing = false;
    await ensureCookielessTabToken({
      isCookieless: isCookielessMode,
      getToken: getAuthToken,
      requestTabToken: requestAuthTokenFromTabs,
      setToken: setMemoryAuthToken,
      isAborted: () => Boolean(store.authFailed),
      onMissingToken: () => {
        missing = true;
        handleAuthFailure(
          "Сессионный токен не найден в текущей вкладке. Введите токен из терминала или откройте рабочую область по ссылке запуска:"
        );
      },
      timeoutMs: 200,
    });
    if (store.authFailed || missing) return;
  }
  startInitialSync();
}

export function init() {
  refreshEls();
  initAuthToken();
  initTheme();
  initSidebarResponsiveness();
  initBrowserPane();

  registerStateCallbacks({
    onRenderAll: () => {
      renderAll();
      renderBrowserPane();
    },
    onRenderHeader: () => {
      renderHeader();
      renderBrowserPane();
    },
    onRenderHealth: renderHealth,
    onRenderFlags: renderFlags,
    onRenderSessionAndBudget: () => {
      renderSessionAndBudget();
      renderBrowserPane();
    },
    onRenderMcpTools: renderMcpTools,
    onRenderScopeCard: renderScopeCard,
    onRenderPhaseBanner: () => {
      renderPhaseBanner();
      renderBrowserPane();
    },
    onRenderMessages: renderMessages,
    onRenderApprovalDock: renderApprovalDock,
    onRenderComposer: renderComposer,
    onRenderLogsModal: renderLogsModal,
    onRenderLogs: appendLogToLogsModal,
    onRenderLogsBadge: renderLogsBadge,
    onRenderSessionsModal: renderSessionsModal,
    onUpdateTimers: renderPhaseTimersOnly,
    onInitialModels: () => handleRefreshModels({ quiet: true }),
    onCancelStreamFlush: cancelScheduledStreamingFlush,
    onStreamRecovered: scheduleStreamingFlush,
    onApprovalChanged: () => {
      if (els.approvalJsonDetails) {
        els.approvalJsonDetails.open = false;
      }
    },
    onAssessmentEvent: () => {
      renderHeader();
      renderPhaseBanner();
      renderBrowserPane();
    },
    isLogsModalOpen: () => Boolean(els.logsModal && !els.logsModal.hidden),
    isSessionsModalOpen: () => Boolean(els.sessionsModal && !els.sessionsModal.hidden),
  });

  registerTransportCallbacks({
    onAssistantDelta: handleAssistantDelta,
    onReasoningDelta: handleReasoningDelta,
    onRenderAuthBanner: renderAuthBanner,
    onRenderHealth: renderHealth,
    onRenderFlags: renderFlags,
    onRenderMessages: renderMessages,
    onRenderScopeCard: renderScopeCard,
    onRenderComposer: renderComposer,
    onRenderSessions: renderSessionAndBudget,
    onCancelStreamingFlush: cancelScheduledStreamingFlush,
    onAuthFailure: handleBrowserAuthFailure,
    onPageHide: handleBrowserPageHide,
    onPageShow: handleBrowserPageShow,
  });

  registerMessageCallbacks({
    onPhaseChange: () => {
      updatePhaseTimerTracking();
      renderHeader();
      renderPhaseBanner();
      renderBrowserPane();
      renderComposer();
      renderSessionAndBudget();
    },
    onContinueTurn: handleContinueTurn,
    onRetryPrompt: handleRetryPrompt,
  });

  bindEvents();
  bindLifecycleEvents();
  document.addEventListener("keydown", handleOverlayFocusTrap);
  renderAll();
  renderBrowserPane();
  void startInitialWorkbenchSync();
}

if (typeof document !== "undefined" && !globalThis.__QWEN_SKIP_AUTO_INIT__) {
  init();
}
