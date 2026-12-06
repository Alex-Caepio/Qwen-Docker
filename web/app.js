import { refreshEls } from "./modules/dom.js";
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
} from "./modules/modals.js";
import {
  renderAll,
  renderComposer,
  renderFlags,
  renderHeader,
  renderHealth,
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
    onRenderLogs: appendLogToLogsModal,
    onRenderCaidoLogs: appendLogToCaidoModal,
    onRenderLogsBadge: renderLogsBadge,
    onUpdateTimers: renderPhaseTimersOnly,
    onInitialModels: () => handleRefreshModels({ quiet: true }),
    onCancelStreamFlush: cancelScheduledStreamingFlush,
    onStreamRecovered: scheduleStreamingFlush,
  });

  registerTransportCallbacks({
    onAssistantDelta: handleAssistantDelta,
    onRenderHealth: renderHealth,
    onRenderFlags: renderFlags,
    onRenderMessages: renderMessages,
    onRenderScopeCard: renderScopeCard,
    onRenderCaidoLoginModal: renderCaidoLoginModal,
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
