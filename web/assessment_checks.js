export const MAX_ARTIFACT_BYTES = 512 * 1024;

/**
 * Compute exact UTF-8 byte length of text for 512 KiB artifact bounds.
 * @param {string} text
 * @returns {number}
 */
export function utf8ByteLength(text) {
  const value = String(text ?? "");
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(value).length;
  }
  if (typeof Buffer !== "undefined") {
    return Buffer.byteLength(value, "utf8");
  }
  return new Blob([value]).size;
}

function finding(rule, severity, title, evidence, recommendation, { owasp_api = "", cwe = "" } = {}) {
  return {
    rule,
    severity,
    title,
    evidence,
    recommendation,
    ...(owasp_api ? { owasp_api } : {}),
    ...(cwe ? { cwe } : {}),
  };
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseJson(input, format) {
  try {
    return JSON.parse(input);
  } catch (_) {
    throw new Error(`Вставьте корректный JSON в формате ${format}.`);
  }
}

function checkHttp(input) {
  const [head] = input.trimStart().split(/\r?\n\r?\n/, 1);
  const [statusLine, ...lines] = head.split(/\r?\n/);
  const match = /^HTTP\/[1-3](?:\.\d)?[\t ]+([1-5]\d{2})(?:[\t ]|$)/i.exec(statusLine);
  if (!match) {
    throw new Error("Вставьте сохранённый HTTP-ответ со строкой статуса HTTP/… и заголовками.");
  }

  const status = Number(match[1]);
  if (status < 200) {
    throw new Error("Вставьте итоговый HTTP-ответ с кодом от 200 до 599.");
  }

  const headers = new Map();
  for (const line of lines) {
    if (!line.trim()) continue;
    const field = /^([!#$%&'*+.^_`|~0-9a-z-]+):[\t ]*(.*)$/i.exec(line);
    if (!field) {
      throw new Error("Проверьте заголовки. Каждая строка должна содержать имя, двоеточие и значение.");
    }
    const name = field[1].toLowerCase();
    const values = headers.get(name) || [];
    values.push(field[2].trim());
    headers.set(name, values);
  }

  const findings = [];
  const contentType = headers.get("content-type")?.[0]?.split(";", 1)[0].trim().toLowerCase();
  const hasBody = ![204, 205, 304].includes(status);
  const hasHtml = hasBody && ["text/html", "application/xhtml+xml"].includes(contentType);
  if (hasHtml) {
    const policies = headers.get("content-security-policy") || [];
    if (!policies.some(Boolean)) {
      findings.push(
        finding(
          "http.csp",
          "medium",
          "HTML-ответ без Content Security Policy",
          "Content-Type указывает на HTML. Применяемый заголовок Content-Security-Policy отсутствует.",
          "Настройте применяемую Content Security Policy с учётом ресурсов приложения.",
          { owasp_api: "API8:2023", cwe: "CWE-693" }
        )
      );
    }

    const frameOptions = headers.get("x-frame-options") || [];
    if (
      !policies.some((policy) => /(?:^|[;,])\s*frame-ancestors\s+\S/i.test(policy)) &&
      !frameOptions.some((value) => /^(deny|sameorigin)$/i.test(value))
    ) {
      findings.push(
        finding(
          "http.frame-protection",
          "low",
          "Не обнаружено ограничение встраивания HTML",
          "В заголовках отсутствуют frame-ancestors и распознаваемый X-Frame-Options.",
          "Укажите разрешённые источники встраивания директивой frame-ancestors.",
          { owasp_api: "API8:2023", cwe: "CWE-1021" }
        )
      );
    }
  }

  const mimeOptions = headers.get("x-content-type-options") || [];
  if (contentType && hasBody && !mimeOptions.some((value) => /^nosniff$/i.test(value))) {
    findings.push(
      finding(
        "http.nosniff",
        "low",
        "Отсутствует указание nosniff",
        "HTTP-ответ содержит Content-Type без распознаваемого X-Content-Type-Options: nosniff.",
        "Установите X-Content-Type-Options: nosniff и проверьте корректность Content-Type.",
        { owasp_api: "API8:2023", cwe: "CWE-693" }
      )
    );
  }

  const cookies = (headers.get("set-cookie") || []).map((value) => value.split(";").slice(1));
  const missingSecure = cookies.filter((attrs) => !attrs.some((attr) => /^secure$/i.test(attr.trim()))).length;
  const missingHttpOnly = cookies.filter((attrs) => !attrs.some((attr) => /^httponly$/i.test(attr.trim()))).length;
  if (missingSecure) {
    findings.push(
      finding(
        "http.cookie-secure",
        "low",
        "Cookie без флага Secure",
        `Строк Set-Cookie без флага Secure: ${missingSecure} из ${cookies.length}.`,
        "Проверьте назначение cookie и установите Secure для cookie, используемых только через HTTPS.",
        { owasp_api: "API8:2023", cwe: "CWE-614" }
      )
    );
  }
  if (missingHttpOnly) {
    findings.push(
      finding(
        "http.cookie-httponly",
        "low",
        "Cookie без флага HttpOnly",
        `Строк Set-Cookie без флага HttpOnly: ${missingHttpOnly} из ${cookies.length}.`,
        "Установите HttpOnly для сессионных cookie и других cookie, которым не нужен доступ из JavaScript.",
        { owasp_api: "API8:2023", cwe: "CWE-1004" }
      )
    );
  }
  return findings;
}

function checkDocker(input) {
  const data = parseJson(input, "docker inspect");
  const containers = Array.isArray(data) ? data : [data];
  if (
    containers.length === 0 ||
    containers.length > 50 ||
    containers.some((item) => !isObject(item) || !isObject(item.Config) || !isObject(item.HostConfig))
  ) {
    throw new Error("Вставьте JSON docker inspect для 1–50 контейнеров с полями Config и HostConfig.");
  }

  const findings = [];
  containers.forEach(({ Config: config, HostConfig: host, Mounts: mounts }, index) => {
    const prefix = `Контейнер ${index + 1} из ${containers.length}.`;
    if (host.Privileged === true) {
      findings.push(
        finding(
          "docker.privileged",
          "high",
          "Включён привилегированный режим",
          `${prefix} HostConfig.Privileged включён.`,
          "Отключите привилегированный режим и предоставьте контейнеру только необходимые права.",
          { cwe: "CWE-250" }
        )
      );
    }
    const hostNamespaces = ["NetworkMode", "PidMode", "IpcMode"].filter((field) => host[field] === "host");
    if (hostNamespaces.length) {
      findings.push(
        finding(
          "docker.host-namespace",
          "medium",
          "Контейнер использует пространство имён хоста",
          `${prefix} Режим host указан для сети, PID или IPC: ${hostNamespaces.join(", ")}.`,
          "Оставьте отдельные пространства имён там, где контейнеру не требуется совместное использование с хостом.",
          { cwe: "CWE-250" }
        )
      );
    }
    if (
      Array.isArray(host.CapAdd) &&
      host.CapAdd.some(
        (capability) =>
          typeof capability === "string" &&
          /^(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|NET_ADMIN)$/i.test(capability)
      )
    ) {
      findings.push(
        finding(
          "docker.capabilities",
          "medium",
          "Добавлены расширенные Linux capabilities",
          `${prefix} HostConfig.CapAdd содержит как минимум одно расширенное право.`,
          "Удалите capabilities, которые не требуются приложению. Предпочтите точечные разрешения.",
          { cwe: "CWE-250" }
        )
      );
    }
    if (
      Array.isArray(host.SecurityOpt) &&
      host.SecurityOpt.some(
        (option) => typeof option === "string" && /^(?:apparmor|seccomp)[=:]unconfined$/i.test(option)
      )
    ) {
      findings.push(
        finding(
          "docker.unconfined",
          "medium",
          "Явно отключён профиль AppArmor или seccomp",
          `${prefix} В HostConfig.SecurityOpt установлен профиль unconfined.`,
          "Используйте профиль Docker по умолчанию или предоставьте ограничивающий профиль для приложения.",
          { cwe: "CWE-693" }
        )
      );
    }
    if (
      Array.isArray(mounts) &&
      mounts.some(
        (mount) =>
          isObject(mount) &&
          [mount.Source, mount.Destination].some(
            (path) => typeof path === "string" && /(?:^|\/)docker\.sock$/.test(path)
          )
      )
    ) {
      findings.push(
        finding(
          "docker.daemon-socket",
          "high",
          "Возможно монтирование сокета Docker",
          `${prefix} В Mounts обнаружен путь, оканчивающийся на docker.sock.`,
          "Проверьте назначение пути и уберите прямой доступ к сокету Docker из контейнеров, которым он не нужен.",
          { cwe: "CWE-732" }
        )
      );
    }
    if (host.ReadonlyRootfs === false) {
      findings.push(
        finding(
          "docker.writable-root",
          "low",
          "Корневая файловая система доступна на запись",
          `${prefix} HostConfig.ReadonlyRootfs отключён.`,
          "По возможности включите режим только для чтения и выделите отдельные пути для записи.",
          { cwe: "CWE-732" }
        )
      );
    }
    if (typeof config.User === "string" && (config.User === "" || /^(?:root|0+)(?::.*)?$/.test(config.User))) {
      findings.push(
        finding(
          "docker.root-user",
          "medium",
          "Контейнер настроен на запуск от root",
          `${prefix} Config.User пуст или явно указывает root / UID 0.`,
          "Задайте выделенного непривилегированного пользователя в образе или конфигурации запуска.",
          { cwe: "CWE-250" }
        )
      );
    }
  });
  return findings;
}

function checkDependencies(input) {
  const manifest = parseJson(input, "package.json");
  const groups = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  if (
    !isObject(manifest) ||
    Object.keys(manifest).length === 0 ||
    groups.some(
      (name) =>
        name in manifest &&
        (!isObject(manifest[name]) || Object.values(manifest[name]).some((version) => typeof version !== "string"))
    )
  ) {
    throw new Error("Вставьте содержимое package.json. Версии зависимостей должны быть строками.");
  }

  const findings = [];
  const versions = groups.slice(0, 3).flatMap((name) => Object.values(manifest[name] || {}));
  const floating = versions.filter(
    (version) => /^(?:\*|latest|x)?$/i.test(version.trim()) || /^npm:[^\s]+@(?:\*|latest|x)$/i.test(version.trim())
  ).length;
  if (floating) {
    findings.push(
      finding(
        "deps.floating-version",
        "medium",
        "Встречаются зависимости без ограничения версии",
        `Открытых спецификаций версий в dependencies, devDependencies и optionalDependencies: ${floating}.`,
        "Укажите согласованные версии или диапазоны и фиксируйте разрешённые версии в lock-файле.",
        { cwe: "CWE-1104" }
      )
    );
  }

  const lifecycle = ["preinstall", "install", "postinstall"].filter(
    (name) => isObject(manifest.scripts) && typeof manifest.scripts[name] === "string" && manifest.scripts[name].trim()
  );
  if (lifecycle.length) {
    findings.push(
      finding(
        "deps.install-lifecycle",
        "info",
        "В package.json указаны сценарии установки",
        `Объявленные сценарии жизненного цикла установки: ${lifecycle.join(", ")}.`,
        "Просмотрите их команды при ревью сборки и запускайте установку с минимальными правами.",
        { cwe: "CWE-829" }
      )
    );
  }

  if (typeof manifest.packageManager !== "string" || !manifest.packageManager.trim()) {
    findings.push(
      finding(
        "deps.package-manager",
        "info",
        "Менеджер пакетов явно не закреплён в манифесте",
        "В package.json нет заполненного поля packageManager.",
        "Если команда фиксирует менеджер и его версию в манифесте, добавьте packageManager и соблюдайте ту же версию в CI.",
        { cwe: "CWE-1104" }
      )
    );
  }
  return findings;
}

function checkSource(input) {
  const rules = [
    {
      id: "source.python.debug",
      severity: "medium",
      cwe: "CWE-489",
      pattern: /\b(?:app|application)\.run\s*\([^#\n)]*\bdebug\s*=\s*True\b/,
      title: "Возможен запуск Python-приложения с включённым debug",
      recommendation: "Проверьте контекст запуска и отключите отладчик для развёрнутых экземпляров.",
    },
    {
      id: "source.python.tls-verification",
      severity: "medium",
      cwe: "CWE-295",
      pattern: /\b(?:verify\s*=\s*False|ssl\._create_unverified_context\s*\()/,
      title: "Возможное отключение проверки TLS-сертификатов",
      recommendation: "Проверьте вызов и настройте доверие к нужному CA с включённой проверкой сертификата.",
    },
    {
      id: "source.python.bind-all-interfaces",
      severity: "info",
      cwe: "CWE-1327",
      pattern: /\b(?:app|application)\.run\s*\([^#\n)]*\bhost\s*=\s*(['"])0\.0\.0\.0\1/,
      title: "Приложение может слушать все IPv4-интерфейсы",
      recommendation: "Проверьте, какие интерфейсы нужны для развёрнувания, и ограничьте доступ настройками сети.",
    },
  ];
  const lines = input.split(/\r?\n/);
  return rules.flatMap(({ id, severity, cwe, pattern, title, recommendation }) => {
    let total = 0;
    const sample = [];
    lines.forEach((line, index) => {
      if (!line.trimStart().startsWith("#") && pattern.test(line)) {
        total += 1;
        if (sample.length < 10) sample.push(index + 1);
      }
    });
    if (!total) return [];
    return [
      finding(
        id,
        severity,
        title,
        `Эвристика по строкам Python: ${sample.join(", ")}${total > sample.length ? ` (всего совпадений: ${total})` : ""}. Требуется ручная проверка контекста.`,
        recommendation,
        { cwe }
      ),
    ];
  });
}

/**
 * Run bounded offline security heuristics over HTTP responses, docker inspect JSON, package.json, or Python code.
 * @param {string} kind
 * @param {string} input
 * @returns {Array}
 */
export function run(kind, input) {
  if (typeof input !== "string" || !input.trim()) throw new Error("Добавьте материал для проверки.");
  if (utf8ByteLength(input) > MAX_ARTIFACT_BYTES) {
    throw new Error("Максимальный размер материала — 512 КиБ.");
  }
  switch (kind) {
    case "http":
      return checkHttp(input);
    case "docker":
      return checkDocker(input);
    case "dependencies":
      return checkDependencies(input);
    case "source":
      return checkSource(input);
    default:
      throw new Error("Выберите поддерживаемый вид проверки.");
  }
}
