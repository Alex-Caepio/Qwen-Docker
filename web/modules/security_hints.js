/**
 * Pure AppArmor / userns / seccomp hint logic decoupled from DOM & state reducers.
 */

import { normalizeSecurityMode } from "./constants.js";
import { store } from "./state.js";

export function readDockerSecurityContext(dockerHealth = store.state.health.docker) {
  const docker = dockerHealth ?? {};
  const dockerReady = Boolean(docker.ok && docker.image_exists);
  const apparmorEnabled = docker.apparmor_enabled !== false;
  const apparmorLoaded = apparmorEnabled && Boolean(docker.apparmor_loaded);
  const restrictUserns = Boolean(docker.apparmor_restrict_userns);
  const usernsDisabled = Boolean(docker.unprivileged_userns_disabled);
  return {
    dockerReady,
    apparmorEnabled,
    apparmorLoaded,
    restrictUserns,
    usernsDisabled,
  };
}

export function isApparmorMissing(dockerHealth = store.state.health.docker) {
  return Boolean(
    dockerHealth &&
      dockerHealth.ok &&
      dockerHealth.image_exists &&
      dockerHealth.apparmor_enabled !== false &&
      !dockerHealth.apparmor_loaded
  );
}

export function getApparmorBannerState(dockerHealth, securityModeOverride) {
  const {
    dockerReady,
    apparmorEnabled,
    apparmorLoaded,
    restrictUserns,
    usernsDisabled,
  } = readDockerSecurityContext(dockerHealth ?? store.state.health.docker);
  const securityMode = normalizeSecurityMode(
    securityModeOverride !== undefined ? securityModeOverride : store.draftFlags.security
  );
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

export function getSecurityHint(securityMode, dockerHealth) {
  const mode = normalizeSecurityMode(securityMode);
  const {
    dockerReady,
    apparmorEnabled,
    apparmorLoaded,
    restrictUserns,
    usernsDisabled,
  } = readDockerSecurityContext(dockerHealth);

  if (usernsDisabled) {
    return {
      text: "unprivileged userns отключён в ядре (Chromium sandbox не запустится)",
      cls: "is-warn",
    };
  }
  if (mode === "auto") {
    if (apparmorLoaded) {
      return { text: "активен AppArmor (qwen-browser + browser-seccomp)", cls: "is-ok" };
    }
    if (dockerReady && !apparmorEnabled) {
      return { text: "AppArmor на хосте не активен — используется browser-seccomp", cls: "is-info" };
    }
    if (dockerReady && restrictUserns) {
      return { text: "ядро ограничивает userns — загрузите профиль qwen-browser", cls: "is-warn" };
    }
    if (dockerReady) {
      return { text: "активен browser-seccomp без sudo (AppArmor unconfined)", cls: "is-info" };
    }
    return { text: "автовыбор (AppArmor / browser-seccomp)", cls: "" };
  }
  if (mode === "unconfined") {
    if (!apparmorEnabled) {
      return { text: "browser-seccomp (AppArmor на хосте не активен)", cls: "is-info" };
    }
    if (restrictUserns && !apparmorLoaded) {
      return { text: "browser-seccomp (на этом ядре userns может требовать qwen-browser)", cls: "is-warn" };
    }
    return { text: "browser-seccomp без sudo (AppArmor unconfined)", cls: "is-info" };
  }
  if (mode === "seccomp") {
    return { text: "строгий seccomp.json (блокирует Chromium sandbox)", cls: "is-warn" };
  }
  if (!apparmorEnabled) {
    return { text: "профиль AppArmor (AppArmor на хосте не активен)", cls: "is-warn" };
  }
  return { text: "профиль AppArmor qwen-browser", cls: apparmorLoaded ? "is-ok" : "is-warn" };
}
