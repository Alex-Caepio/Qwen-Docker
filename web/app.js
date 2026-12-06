import { els, refreshEls } from "./modules/dom.js";
import { initTheme } from "./modules/utils.js";
import { registerStateCallbacks, updatePhaseTimerTracking } from "./modules/state.js";
import {
  bindLifecycleEvents,
  initAuthToken,
  registerTransportCallbacks,
  startInitialSync,
} from "./modules/transport.js";
import {
  cancelScheduledStreamingFlush,
  handleAssistantDelta,
  registerMessageCallbacks,
  renderMessages,
  scheduleStreamingFlush,
} from "./modules/messages.js";
import {
  appendLogToCaidoModal,
  appendLogToLogsModal,
  handleOverlayFocusTrap,
  initSidebarResponsiveness,
  renderCaidoLoginModal,
  renderLogsBadge,
  renderLogsModal,
} from "./modules/modals.js";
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
import { bindEvents, handleRefreshModels } from "./modules/actions.js";

function init() {
  refreshEls();
  initAuthToken();
  initTheme();
  initSidebarResponsiveness();

  registerStateCallbacks({
    onRenderAll: renderAll,
    onRenderHeader: renderHeader,
    onRenderHealth: renderHealth,
    onRenderFlags: renderFlags,
    onRenderSessionAndBudget: renderSessionAndBudget,
    onRenderMcpTools: renderMcpTools,
    onRenderScopeCard: renderScopeCard,
    onRenderPhaseBanner: renderPhaseBanner,
    onRenderMessages: renderMessages,
    onRenderApprovalDock: renderApprovalDock,
    onRenderComposer: renderComposer,
    onRenderCaidoLoginModal: renderCaidoLoginModal,
    onRenderLogsModal: renderLogsModal,
    onRenderLogs: appendLogToLogsModal,
    onRenderCaidoLogs: appendLogToCaidoModal,
    onRenderLogsBadge: renderLogsBadge,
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
    },
    isLogsModalOpen: () => Boolean(els.logsModal && !els.logsModal.hidden),
    isCaidoLoginModalOpen: () => Boolean(els.caidoLoginModal && !els.caidoLoginModal.hidden),
  });

  registerTransportCallbacks({
    onAssistantDelta: handleAssistantDelta,
    onRenderAuthBanner: renderAuthBanner,
    onRenderHealth: renderHealth,
    onRenderFlags: renderFlags,
    onRenderMessages: renderMessages,
    onRenderScopeCard: renderScopeCard,
    onRenderCaidoLoginModal: renderCaidoLoginModal,
    onRenderComposer: renderComposer,
    onCancelStreamingFlush: cancelScheduledStreamingFlush,
  });

  registerMessageCallbacks({
    onPhaseChange: () => {
      updatePhaseTimerTracking();
      renderHeader();
      renderPhaseBanner();
      renderComposer();
      renderSessionAndBudget();
    },
  });

  bindEvents();
  bindLifecycleEvents();
  document.addEventListener("keydown", handleOverlayFocusTrap);
  renderAll();
  startInitialSync();
}

init();
