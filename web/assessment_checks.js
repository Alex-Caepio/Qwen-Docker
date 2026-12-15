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

function extractFinalHttpHeaderBlock(input) {
  const normalized = input.trimStart();
  const blocks = normalized.split(/\r?\n\r?\n/);
  let idx = 0;
  while (idx + 1 < blocks.length) {
    const firstLine = blocks[idx].split(/\r?\n/, 1)[0];
    const m = /^HTTP\/[1-3](?:\.\d)?[\t ]+([1-5]\d{2})(?:[\t ]+(.*))?$/i.exec(firstLine);
    const nextFirstLine = blocks[idx + 1].split(/\r?\n/, 1)[0];
    if (!m || !/^HTTP\/[1-3](?:\.\d)?[\t ]+[1-5]\d{2}(?:[\t ]|$)/i.test(nextFirstLine)) {
      break;
    }
    const st = Number(m[1]);
    const reason = String(m[2] || "");
    if (st < 200 || (st === 200 && /\bconnection established\b/i.test(reason))) {
      idx += 1;
      continue;
    }
    break;
  }
  return blocks[idx] || "";
}

function checkHttp(input) {
  const head = extractFinalHttpHeaderBlock(input);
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
    } else {
      const unsafeTokens = [];
      for (const policy of policies) {
        for (const directive of String(policy || "").split(";")) {
          const dirMatch = /^\s*(default-src|script-src|script-src-elem)\s+(.+)$/i.exec(directive);
          if (!dirMatch) continue;
          const dirName = dirMatch[1].toLowerCase();
          const vals = dirMatch[2].trim().split(/\s+/);
          for (const tok of vals) {
            const lower = tok.toLowerCase();
            if (lower === "'unsafe-inline'" || lower === "'unsafe-eval'" || lower === "*") {
              unsafeTokens.push(`${dirName}: ${tok}`);
            }
          }
        }
      }
      if (unsafeTokens.length) {
        findings.push(
          finding(
            "http.csp-weak",
            "medium",
            "Ослабленная директива Content Security Policy",
            `В CSP обнаружены небезопасные источники скриптов: ${[...new Set(unsafeTokens)].slice(0, 6).join(", ")}.`,
            "Уберите 'unsafe-inline', 'unsafe-eval' и wildcard (*) из script-src/default-src; используйте nonce или строгие хэши.",
            { owasp_api: "API8:2023", cwe: "CWE-693" }
          )
        );
      }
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

  const hstsValues = headers.get("strict-transport-security") || [];
  if (!hstsValues.some((value) => /\bmax-age\s*=\s*[1-9]\d*/i.test(value))) {
    findings.push(
      finding(
        "http.hsts",
        "low",
        "Отсутствует заголовок Strict-Transport-Security (HSTS)",
        "В заголовках ответа нет Strict-Transport-Security с ненулевым max-age.",
        "Для HTTPS-сервисов настройте Strict-Transport-Security (например, max-age=31536000; includeSubDomains).",
        { owasp_api: "API8:2023", cwe: "CWE-319" }
      )
    );
  }

  const referrerValues = headers.get("referrer-policy") || [];
  if (hasBody && contentType && !referrerValues.some(Boolean)) {
    findings.push(
      finding(
        "http.referrer-policy",
        "low",
        "Отсутствует заголовок Referrer-Policy",
        "В HTTP-ответе не указан заголовок Referrer-Policy для ограничения утечки URL/параметров.",
        "Установите Referrer-Policy: strict-origin-when-cross-origin или no-referrer.",
        { owasp_api: "API8:2023", cwe: "CWE-116" }
      )
    );
  }

  const acaoValues = headers.get("access-control-allow-origin") || [];
  const acacValues = headers.get("access-control-allow-credentials") || [];
  const hasWildcardAcao = acaoValues.some((v) => v.trim() === "*");
  const hasNullAcao = acaoValues.some((v) => v.trim().toLowerCase() === "null");
  const allowsCredentials = acacValues.some((v) => v.trim().toLowerCase() === "true");
  if (hasWildcardAcao && allowsCredentials) {
    findings.push(
      finding(
        "http.cors-wildcard-credentials",
        "high",
        "Опасный CORS: Access-Control-Allow-Origin: * с Allow-Credentials",
        "Заголовок Access-Control-Allow-Origin: * сочетается с Access-Control-Allow-Credentials: true.",
        "Не сочетайте wildcard (*) с учётными данными; задайте явный белый список доверенных Origin.",
        { owasp_api: "API8:2023", cwe: "CWE-942" }
      )
    );
  } else if (hasNullAcao) {
    findings.push(
      finding(
        "http.cors-null-origin",
        "medium",
        "CORS разрешает небезопасный Origin: null",
        "Заголовок Access-Control-Allow-Origin допускает значение null, что открывает доступ из sandboxed iframe и data: URI.",
        "Исключите null из разрешённых Origin и используйте точный список доверенных доменов.",
        { owasp_api: "API8:2023", cwe: "CWE-942" }
      )
    );
  }

  const cookies = (headers.get("set-cookie") || []).map((value) => value.split(";").slice(1));
  const missingSecure = cookies.filter((attrs) => !attrs.some((attr) => /^secure$/i.test(attr.trim()))).length;
  const missingHttpOnly = cookies.filter((attrs) => !attrs.some((attr) => /^httponly$/i.test(attr.trim()))).length;
  let missingSameSite = 0;
  let unsafeSameSiteNone = 0;
  for (const attrs of cookies) {
    const trimmed = attrs.map((a) => a.trim());
    const hasSecure = trimmed.some((a) => /^secure$/i.test(a));
    const ssAttr = trimmed.find((a) => /^samesite\s*=/i.test(a));
    if (!ssAttr) {
      missingSameSite += 1;
    } else if (/^samesite\s*=\s*none$/i.test(ssAttr) && !hasSecure) {
      unsafeSameSiteNone += 1;
    }
  }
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
  if (unsafeSameSiteNone || missingSameSite) {
    findings.push(
      finding(
        "http.cookie-samesite",
        unsafeSameSiteNone ? "medium" : "low",
        "Cookie без корректного атрибута SameSite",
        `Строк Set-Cookie с проблемой SameSite: отсутствует=${missingSameSite}, SameSite=None без Secure=${unsafeSameSiteNone} (из ${cookies.length}).`,
        "Укажите SameSite=Lax или SameSite=Strict (а для SameSite=None обязательно добавьте Secure).",
        { owasp_api: "API8:2023", cwe: "CWE-1275" }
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
          /^(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|SYS_CHROOT|DAC_OVERRIDE|DAC_READ_SEARCH|NET_ADMIN|BPF|PERFMON)$/i.test(
            capability.trim()
          )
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
    const secOpts = Array.isArray(host.SecurityOpt) ? host.SecurityOpt : [];
    if (
      secOpts.some(
        (option) => typeof option === "string" && /^(?:apparmor|seccomp)[=:]unconfined$/i.test(option.trim())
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
      !secOpts.some(
        (option) =>
          typeof option === "string" &&
          /^no-new-privileges(?:[:=](?:true|1))?$/i.test(option.trim())
      )
    ) {
      findings.push(
        finding(
          "docker.no-new-privileges",
          "low",
          "Не задан флаг no-new-privileges",
          `${prefix} В HostConfig.SecurityOpt отсутствует запрет повышения привилегий (no-new-privileges).`,
          "Добавьте --security-opt no-new-privileges:true для блокировки эскалации через setuid/setgid и capabilities файлов.",
          { cwe: "CWE-250" }
        )
      );
    }
    const binds = Array.isArray(host.Binds) ? host.Binds : [];
    const hasSocketMount =
      (Array.isArray(mounts) &&
        mounts.some(
          (mount) =>
            isObject(mount) &&
            [mount.Source, mount.Destination].some(
              (path) => typeof path === "string" && /(?:^|\/)docker\.sock$/.test(path.trim())
            )
        )) ||
      binds.some(
        (bind) =>
          typeof bind === "string" &&
          bind
            .split(":")
            .slice(0, 2)
            .some((part) => /(?:^|\/)docker\.sock$/.test(part.trim()))
      );
    if (hasSocketMount) {
      findings.push(
        finding(
          "docker.daemon-socket",
          "high",
          "Возможно монтирование сокета Docker",
          `${prefix} В Mounts или HostConfig.Binds обнаружен путь, оканчивающийся на docker.sock.`,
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
    const rawUser = config.User;
    const isMissingOrRootUser =
      rawUser === undefined ||
      rawUser === null ||
      (typeof rawUser === "string" && (rawUser.trim() === "" || /^(?:root|0+)(?::.*)?$/i.test(rawUser.trim())));
    if (isMissingOrRootUser) {
      findings.push(
        finding(
          "docker.root-user",
          "medium",
          "Контейнер настроен на запуск от root",
          `${prefix} Config.User отсутствует, пуст или явно указывает root / UID 0.`,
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

function stripPythonCommentsPreserveLines(input) {
  let out = "";
  let quote = "";
  let triple = false;
  let escapeNext = false;
  let inComment = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inComment) {
      if (ch === "\n") {
        inComment = false;
        out += "\n";
      } else {
        out += ch === "\r" ? "\r" : " ";
      }
      continue;
    }
    if (quote) {
      out += ch;
      if (escapeNext) {
        escapeNext = false;
        continue;
      }
      if (ch === "\\") {
        escapeNext = true;
        continue;
      }
      if (triple) {
        if (input.slice(i, i + 3) === quote.repeat(3)) {
          out += quote + quote;
          i += 2;
          quote = "";
          triple = false;
        }
      } else if (ch === quote) {
        quote = "";
      }
      continue;
    }
    if (ch === "#") {
      inComment = true;
      out += " ";
      continue;
    }
    if (ch === "'" || ch === '"') {
      if (input.slice(i, i + 3) === ch.repeat(3)) {
        quote = ch;
        triple = true;
        out += ch.repeat(3);
        i += 2;
      } else {
        quote = ch;
        triple = false;
        out += ch;
      }
      continue;
    }
    out += ch;
  }
  return out;
}

function lineNumberAtOffset(text, offset) {
  let line = 1;
  for (let i = 0; i < offset; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function checkSource(input) {
  const rules = [
    {
      id: "source.python.debug",
      severity: "medium",
      cwe: "CWE-489",
      pattern: /\b(?:app|application)\.run\s*\([^)]{0,2000}\bdebug\s*=\s*True\b/g,
      title: "Возможен запуск Python-приложения с включённым debug",
      recommendation: "Проверьте контекст запуска и отключите отладчик для развёрнутых экземпляров.",
    },
    {
      id: "source.python.tls-verification",
      severity: "medium",
      cwe: "CWE-295",
      pattern: /\b(?:verify\s*=\s*False|ssl\._create_unverified_context\s*\()/g,
      title: "Возможное отключение проверки TLS-сертификатов",
      recommendation: "Проверьте вызов и настройте доверие к нужному CA с включённой проверкой сертификата.",
    },
    {
      id: "source.python.bind-all-interfaces",
      severity: "info",
      cwe: "CWE-1327",
      pattern: /\b(?:app|application)\.run\s*\([^)]{0,2000}\bhost\s*=\s*(['"])0\.0\.0\.0\1/g,
      title: "Приложение может слушать все IPv4-интерфейсы",
      recommendation: "Проверьте, какие интерфейсы нужны для развёрнувания, и ограничьте доступ настройками сети.",
    },
    {
      id: "source.python.subprocess-shell",
      severity: "medium",
      cwe: "CWE-78",
      pattern: /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]{0,2000}\bshell\s*=\s*True\b/g,
      title: "Запуск подпроцесса с shell=True",
      recommendation: "Передавайте список аргументов с shell=False для исключения командной инъекции.",
    },
    {
      id: "source.python.unsafe-yaml",
      severity: "high",
      cwe: "CWE-502",
      pattern: /\byaml\.load\s*\((?![^)]{0,2000}\bLoader\s*=\s*(?:yaml\.)?C?SafeLoader\b)[^)]{0,2000}\)/g,
      title: "Небезопасная десериализация YAML через yaml.load",
      recommendation: "Используйте yaml.safe_load(...) или явно укажите Loader=yaml.SafeLoader.",
    },
    {
      id: "source.python.unsafe-eval-pickle",
      severity: "medium",
      cwe: "CWE-502",
      pattern: /\b(?:(?:pickle|cPickle)\.(?:loads|load)|eval|exec)\s*\(/g,
      title: "Вызов eval/exec или небезопасной десериализации pickle",
      recommendation: "Избегайте eval/exec и pickle для ненадёжных данных; используйте ast.literal_eval или JSON.",
    },
  ];
  const cleaned = stripPythonCommentsPreserveLines(input);
  return rules.flatMap(({ id, severity, cwe, pattern, title, recommendation }) => {
    pattern.lastIndex = 0;
    let total = 0;
    const sample = [];
    const seenLines = new Set();
    let match;
    while ((match = pattern.exec(cleaned)) !== null) {
      total += 1;
      const lineNo = lineNumberAtOffset(cleaned, match.index);
      if (!seenLines.has(lineNo) && sample.length < 10) {
        seenLines.add(lineNo);
        sample.push(lineNo);
      }
      if (match.index === pattern.lastIndex) pattern.lastIndex += 1;
    }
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
