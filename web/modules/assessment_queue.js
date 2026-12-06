import {
  MAX_CHECKS,
  cancelAssessment,
  sendAssessment,
} from "./assessment_helpers.js";

/**
 * Build a standard AbortError instance for queue/single-run cancellation.
 * @param {string} [messageText]
 * @returns {Error}
 */
export function createAbortError(messageText = "Серия отменена пользователем.") {
  const err = new Error(messageText);
  err.name = "AbortError";
  return err;
}

/**
 * Wait for `ms` milliseconds while racing against queue abort signal.
 * @param {number} ms
 * @param {{cancelled: boolean, controller: AbortController}} queue
 * @returns {Promise<void>}
 */
export function waitQueueStep(ms, queue) {
  if (queue.cancelled || queue.controller.signal.aborted) {
    return Promise.reject(createAbortError());
  }
  if (!ms || ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const signal = queue.controller.signal;
    const onAbort = () => {
      clearTimeout(timerId);
      reject(createAbortError());
    };
    const timerId = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Pause cleanly before the next queue URL if paused, and apply the configured inter-request delay.
 * @param {number} delayMs
 * @param {{paused: boolean, cancelled: boolean, controller: AbortController, resumeWaiter: Function|null}} queue
 * @returns {Promise<void>}
 */
export async function waitWhilePausedOrDelay(delayMs, queue) {
  const waitPaused = async () => {
    while (queue.paused) {
      if (queue.cancelled || queue.controller.signal.aborted) {
        throw createAbortError();
      }
      await new Promise((resolve, reject) => {
        const signal = queue.controller.signal;
        const cleanup = () => {
          signal.removeEventListener("abort", onAbort);
          queue.resumeWaiter = null;
        };
        const onAbort = () => {
          cleanup();
          reject(createAbortError());
        };
        queue.resumeWaiter = () => {
          cleanup();
          resolve();
        };
        signal.addEventListener("abort", onAbort, { once: true });
      });
    }
  };

  await waitPaused();
  if (delayMs > 0) {
    await waitQueueStep(delayMs, queue);
    await waitPaused();
  }
}

function focusMessageWhileStopping(el, targetName, triggerBtn) {
  if (typeof document === "undefined" || document.activeElement !== triggerBtn) {
    return null;
  }
  const msgEl = el(`${targetName}-message`);
  if (msgEl) {
    if (!msgEl.hasAttribute?.("tabindex") && msgEl.tabIndex < 0 === false) {
      msgEl.setAttribute?.("tabindex", "-1");
      msgEl.tabIndex = -1;
    }
    msgEl.focus?.();
  }
  return msgEl;
}

function restoreFocusAfterUnlock(el, targetName, msgEl, fallbackTarget) {
  if (typeof document === "undefined" || !fallbackTarget) return;
  const active = document.activeElement;
  if (active === msgEl || !active || active === document.body) {
    fallbackTarget.focus?.();
  }
}

/**
 * Bind single-run assessment execution (active/access/API) and active URL queue controls,
 * including host cancellation and WCAG focus preservation across button disable transitions.
 * @param {object} ctx
 * @returns {{runSingle: (opts: object) => Promise<void>, isBusy: () => boolean}}
 */
export function bindAssessmentRunner({
  el,
  getReport,
  getAssetId,
  isUnloading,
  getBusy,
  setBusyState,
  message,
  recordActive,
  shouldClearSecretsAfterSuccess,
  clearFormCredentials,
  handleAuthError,
  buildActivePayload,
}) {
  let activeQueue = null;
  let activeSingleRun = null;

  const cancelSingleAssessment = () => {
    if (!activeSingleRun || activeSingleRun.cancelRequested) return;
    activeSingleRun.cancelRequested = true;
    const cancelBtn = activeSingleRun.cancelBtn;
    activeSingleRun.stoppedFocusMsg = focusMessageWhileStopping(
      el,
      activeSingleRun.panelName,
      cancelBtn
    );
    if (cancelBtn) cancelBtn.disabled = true;
    activeSingleRun.controller.abort();
    message(activeSingleRun.panelName, "Остановка проверки…");
    activeSingleRun.cancelPromise = cancelAssessment().catch((err) => {
      if (err?.status === 401 || err?.status === 403) handleAuthError(err.message);
    });
  };

  for (const cancelId of ["active-cancel", "access-cancel", "api-cancel"]) {
    el(cancelId)?.addEventListener("click", cancelSingleAssessment);
  }

  const runSingle = async ({
    panelName,
    formEl,
    cancelBtn,
    busyMessage,
    credentialScope,
    buildPayload,
    validatePayload = null,
    retestId = "",
  }) => {
    const targetAssetId = getAssetId();
    const targetReport = getReport();
    let payload;
    try {
      payload = buildPayload();
    } catch (error) {
      return message(panelName, error.message, true);
    }
    if (validatePayload && !validatePayload(payload)) return;
    if (targetReport.checks.length >= MAX_CHECKS) {
      return message(panelName, `Отчёт вмещает до ${MAX_CHECKS} проверок.`, true);
    }
    const button = formEl.querySelector('button[type="submit"]');
    const runState = {
      panelName,
      cancelBtn,
      controller: new AbortController(),
      cancelRequested: false,
      cancelPromise: null,
      stoppedFocusMsg: null,
    };
    activeSingleRun = runState;
    setBusyState(true, button);
    if (cancelBtn) cancelBtn.disabled = false;
    message(panelName, busyMessage);
    try {
      const result = await sendAssessment(payload, { signal: runState.controller.signal });
      if (runState.cancelRequested || result?.cancelled === true || result?.status === "cancelled") {
        if (targetReport === getReport()) message(panelName, "Проверка отменена пользователем.", false);
        return;
      }
      recordActive(payload, result, targetAssetId, targetReport, retestId);
      if (shouldClearSecretsAfterSuccess()) clearFormCredentials(credentialScope);
    } catch (error) {
      if (runState.cancelRequested || error?.name === "AbortError") {
        if (targetReport === getReport()) message(panelName, "Проверка отменена пользователем.", false);
      } else {
        if (targetReport === getReport()) message(panelName, error.message, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
    } finally {
      if (runState.cancelPromise) {
        await runState.cancelPromise.catch(() => {});
      }
      if (activeSingleRun === runState) activeSingleRun = null;
      if (cancelBtn) cancelBtn.disabled = true;
      setBusyState(false, button);
      if (runState.stoppedFocusMsg) {
        restoreFocusAfterUnlock(el, panelName, runState.stoppedFocusMsg, button);
      }
    }
  };

  el("active-start-queue")?.addEventListener("click", async () => {
    const assetId = getAssetId();
    const report = getReport();
    if (isUnloading() || !assetId || getBusy()) return;
    const urls = el("active-queue").value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!urls.length || urls.length > 10 || new Set(urls).size !== urls.length) {
      return message("active", "Укажите от 1 до 10 разных URL.", true);
    }
    if (el("active-raw").value) {
      return message("active", "Скопированный запрос запускается отдельно для одного URL.", true);
    }
    if (report.checks.length + urls.length > MAX_CHECKS) {
      return message("active", "Не хватит места в истории проверок.", true);
    }
    let payloads;
    try {
      payloads = urls.map(buildActivePayload);
    } catch (error) {
      return message("active", error.message, true);
    }
    if (payloads.some((payload) => !payload.scenarios.length)) {
      return message("active", "Выберите сценарии.", true);
    }
    const targetAssetId = assetId;
    const targetReport = report;
    const queue = {
      paused: false,
      cancelled: false,
      controller: new AbortController(),
      resumeWaiter: null,
      cancelPromise: null,
      stoppedFocusMsg: null,
    };
    activeQueue = queue;
    const startBtn = el("active-start-queue");
    setBusyState(true, startBtn);
    el("active-pause-queue").disabled = false;
    el("active-resume-queue").disabled = true;
    if (el("active-cancel-queue")) el("active-cancel-queue").disabled = false;
    let completed = 0;
    try {
      for (const payload of payloads) {
        if (targetReport !== getReport() || !getReport().assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        await waitWhilePausedOrDelay(completed > 0 ? payload.delay_ms : 0, queue);
        if (targetReport !== getReport() || !getReport().assets.some((item) => item.id === targetAssetId)) {
          throw new Error("Черновик или актив изменился во время серии.");
        }
        message("active", `Серия: ${completed + 1} из ${payloads.length}…`);
        const result = await sendAssessment(payload, { signal: queue.controller.signal });
        if (queue.cancelled || result?.cancelled === true || result?.status === "cancelled") {
          throw createAbortError();
        }
        recordActive(payload, result, targetAssetId, targetReport);
        completed += 1;
      }
      message("active", `Серия завершена: ${completed} из ${payloads.length}.`);
      if (shouldClearSecretsAfterSuccess()) clearFormCredentials("active");
    } catch (error) {
      if (queue.cancelled || error?.name === "AbortError") {
        message("active", `Серия отменена после ${completed} проверок.`, false);
      } else {
        message("active", `Серия остановлена после ${completed} проверок: ${error.message}`, true);
        if (error?.status === 401 || error?.status === 403) handleAuthError(error.message);
      }
    } finally {
      if (queue.cancelPromise) {
        await queue.cancelPromise.catch(() => {});
      }
      activeQueue = null;
      setBusyState(false, startBtn);
      el("active-pause-queue").disabled = true;
      el("active-resume-queue").disabled = true;
      if (el("active-cancel-queue")) el("active-cancel-queue").disabled = true;
      if (queue.stoppedFocusMsg) {
        restoreFocusAfterUnlock(el, "active", queue.stoppedFocusMsg, startBtn);
      }
    }
  });

  el("active-pause-queue")?.addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    const pauseBtn = el("active-pause-queue");
    const resumeBtn = el("active-resume-queue");
    const hadFocus = typeof document !== "undefined" && document.activeElement === pauseBtn;
    activeQueue.paused = true;
    pauseBtn.disabled = true;
    resumeBtn.disabled = false;
    message("active", "Серия на паузе перед следующим URL.");
    if (hadFocus) resumeBtn.focus?.();
  });

  el("active-resume-queue")?.addEventListener("click", () => {
    if (!activeQueue || activeQueue.cancelled) return;
    const pauseBtn = el("active-pause-queue");
    const resumeBtn = el("active-resume-queue");
    const hadFocus = typeof document !== "undefined" && document.activeElement === resumeBtn;
    activeQueue.paused = false;
    pauseBtn.disabled = false;
    resumeBtn.disabled = true;
    activeQueue.resumeWaiter?.();
    if (hadFocus) pauseBtn.focus?.();
  });

  el("active-cancel-queue")?.addEventListener("click", () => {
    if (!activeQueue) return;
    const pauseBtn = el("active-pause-queue");
    const resumeBtn = el("active-resume-queue");
    const cancelQueueBtn = el("active-cancel-queue");
    activeQueue.stoppedFocusMsg = focusMessageWhileStopping(el, "active", cancelQueueBtn);
    activeQueue.cancelled = true;
    activeQueue.paused = false;
    activeQueue.resumeWaiter = null;
    activeQueue.controller.abort();
    activeQueue.cancelPromise = cancelAssessment().catch((err) => {
      if (err?.status === 401 || err?.status === 403) handleAuthError(err.message);
    });
    if (pauseBtn) pauseBtn.disabled = true;
    if (resumeBtn) resumeBtn.disabled = true;
    if (cancelQueueBtn) cancelQueueBtn.disabled = true;
    message("active", "Остановка серии…");
  });

  return {
    runSingle,
    isBusy: () => Boolean(getBusy() || activeSingleRun || activeQueue),
  };
}
