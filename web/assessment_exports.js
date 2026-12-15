import {
  CHECKS,
  SEVERITIES,
  SOURCES,
  STATUSES,
  formatComparisonDetailsSpec,
  formatDiagnosticsDetailsSpec,
  formatOutcomeSummaryEntry,
  formatSpecDetailsSpec,
  sanitizeCheckMethod,
  sanitizeCheckOutcomes,
  sanitizeComparison,
  sanitizeFindingTag,
  sanitizeNonSecretUrl,
  sanitizeSpecSummary,
} from "./modules/assessment_helpers.js";

function fnv1aHex(text) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const s = String(text ?? "");
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= code + i;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

export function toSarif(report) {
  const assets = Array.isArray(report?.assets) ? report.assets : [];
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const validFindings = findings.filter((item) => item && typeof item === "object");
  const assetNameById = new Map(
    assets
      .filter((asset) => asset && typeof asset === "object")
      .map((asset) => [asset.id, typeof asset.name === "string" ? asset.name : ""])
  );

  const levels = { critical: "error", high: "error", medium: "warning", low: "note", info: "none" };
  const sevOrder = Object.keys(SEVERITIES);
  const sanitizeSummaryText = (raw) =>
    String(raw || "")
      .replace(/https?:\/\/[^\s"'<>]+/gi, (m) => sanitizeNonSecretUrl(m) || "[REDACTED_URL]")
      .replace(/[\x00-\x1f\x7f]/g, " ")
      .slice(0, 300);

  const ruleMap = new Map();
  for (const item of validFindings) {
    const ruleId = String(item.rule || "UNKNOWN").trim() || "UNKNOWN";
    const rawSev = typeof item.severity === "string" ? item.severity.trim().toLowerCase() : "";
    const sevRank = sevOrder.includes(rawSev) ? sevOrder.indexOf(rawSev) : 99;
    const itemTitle = typeof item.title === "string" && item.title.trim() ? item.title.trim() : ruleId;
    let entry = ruleMap.get(ruleId);
    if (!entry) {
      entry = {
        id: ruleId,
        shortDescription: itemTitle,
        titles: new Set([itemTitle]),
        bestRank: sevRank,
        level: levels[rawSev] || "warning",
        tags: new Set(),
      };
      ruleMap.set(ruleId, entry);
    } else {
      entry.titles.add(itemTitle);
      if (sevRank < entry.bestRank) {
        entry.bestRank = sevRank;
        entry.level = levels[rawSev] || "warning";
      }
    }
    const owaspApi = sanitizeFindingTag(item.owasp_api, 48);
    const cwe = sanitizeFindingTag(item.cwe, 48);
    if (owaspApi) entry.tags.add(owaspApi);
    if (cwe) entry.tags.add(cwe);
  }

  const rules = Array.from(ruleMap.values()).map((entry) => {
    const descriptor = {
      id: entry.id,
      shortDescription: { text: entry.shortDescription },
      defaultConfiguration: { level: entry.level },
    };
    if (entry.titles.size > 1) {
      descriptor.fullDescription = { text: Array.from(entry.titles).slice(0, 10).join(" | ") };
    }
    if (entry.tags.size > 0) {
      descriptor.properties = { tags: Array.from(entry.tags) };
    }
    return descriptor;
  });

  const results = validFindings.map((item) => {
    const ruleId = String(item.rule || "UNKNOWN").trim() || "UNKNOWN";
    const assetName = assetNameById.get(item.assetId) || "";
    const rawSeverity = typeof item.severity === "string" ? item.severity.trim().toLowerCase() : "";
    const titleText = typeof item.title === "string" ? item.title.trim() : "";
    const props = {
      asset: assetName,
      status: typeof item.status === "string" ? item.status : "",
      recommendation: typeof item.recommendation === "string" ? item.recommendation : "",
      source: typeof item.source === "string" ? item.source : "",
    };
    if (titleText) props.title = titleText;
    if (Object.hasOwn(SEVERITIES, rawSeverity)) {
      props.severity = rawSeverity;
    }
    const targetUrl = sanitizeNonSecretUrl(item.target_url || "");
    if (targetUrl) props.target_url = targetUrl;
    const method = sanitizeCheckMethod(item.method || "");
    if (method) props.method = method;
    const owaspApi = sanitizeFindingTag(item.owasp_api, 48);
    if (owaspApi) props.owasp_api = owaspApi;
    const cwe = sanitizeFindingTag(item.cwe, 48);
    if (cwe) props.cwe = cwe;

    const evidenceText = typeof item.evidence === "string" ? item.evidence.trim() : "";
    const messageText = [titleText, evidenceText].filter(Boolean).join("\n") || ruleId;
    const artifactUri =
      targetUrl ||
      (assetName && /^https?:\/\//i.test(assetName)
        ? sanitizeNonSecretUrl(assetName) || "assessment://target"
        : assetName
          ? `asset://${encodeURIComponent(assetName)}`
          : "assessment://target");
    const location = {
      physicalLocation: {
        artifactLocation: { uri: artifactUri },
      },
      ...(assetName ? { logicalLocations: [{ name: assetName, kind: "asset" }] } : {}),
    };
    const fingerprintInput = [ruleId, method, targetUrl || assetName, titleText, evidenceText].join("\u0000");

    return {
      ruleId,
      level: levels[rawSeverity] || "warning",
      message: { text: messageText },
      locations: [location],
      partialFingerprints: {
        "qwenAssessment/v1": fnv1aHex(fingerprintInput),
      },
      properties: props,
    };
  });

  const safeChecks = checks
    .filter((chk) => chk && typeof chk === "object")
    .map((chk) => {
      const outcomes = sanitizeCheckOutcomes(chk.outcomes);
      const comparison = sanitizeComparison(chk.comparison);
      const specSummary = sanitizeSpecSummary(chk.spec_summary);
      const method = sanitizeCheckMethod(chk.method || "");
      return {
        asset: assetNameById.get(chk.assetId) || "",
        kind: chk.kind || "",
        at: chk.at || "",
        count: Number.isInteger(chk.count) ? chk.count : 0,
        ...(method ? { method } : {}),
        ...(chk.summary ? { summary: sanitizeSummaryText(chk.summary) } : {}),
        ...(outcomes.length ? { outcomes } : {}),
        ...(comparison?.length ? { comparison } : {}),
        ...(specSummary ? { spec_summary: specSummary } : {}),
      };
    });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Qwen Defensive Assessment", semanticVersion: "1.0.0", rules } },
      results,
      properties: {
        checkCount: safeChecks.length,
        findingCount: results.length,
        checks: safeChecks,
      },
    }],
  };
}

const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);

function renderDiagnosticsHtml(diag) {
  const spec = formatDiagnosticsDetailsSpec(diag);
  if (!spec) return "";
  const rows = spec.items
    .map((entry) => `<dt>${escape(entry.label)}</dt><dd${entry.mono ? ' class="mono"' : ""}>${escape(entry.value)}</dd>`)
    .join("");
  return `<details class="diag"><summary>${escape(spec.summaryText)}</summary><dl class="diag-grid">${rows}</dl></details>`;
}

const htmlDateFormat = new Intl.DateTimeFormat("ru", { dateStyle: "medium", timeStyle: "short" });

function formatHtmlTimestamp(value) {
  if (typeof value !== "string" && typeof value !== "number") return "";
  const dt = new Date(value);
  if (Number.isNaN(dt.getTime())) {
    return typeof value === "string" ? value.trim() : "";
  }
  return htmlDateFormat.format(dt);
}

function renderClassificationTagsHtml({ owaspApi = "", cwe = "" } = {}) {
  const cleanOwasp = sanitizeFindingTag(owaspApi, 48);
  const cleanCwe = sanitizeFindingTag(cwe, 48);
  return [
    cleanOwasp ? `<span class="tag tag-owasp mono">${escape(cleanOwasp)}</span>` : "",
    cleanCwe ? `<span class="tag mono">${escape(cleanCwe)}</span>` : "",
  ].filter(Boolean);
}

function renderComparisonHtml(comparison) {
  const safeCmp = sanitizeComparison(comparison);
  const spec = formatComparisonDetailsSpec(safeCmp);
  if (!spec) return "";
  const headHtml = spec.headers.map((h) => `<th>${escape(h)}</th>`).join("");
  const rows = spec.rows
    .map((cells) =>
      `<tr><td>${escape(cells.role)}</td><td class="mono">${escape(cells.method)}</td><td class="mono">${escape(cells.url)}</td><td class="mono">${escape(cells.statusText)}</td><td class="mono">${escape(cells.bytesText)}</td><td class="mono">${escape(cells.shaShort)}</td></tr>`
    )
    .join("");
  return `<p class="meta">Сравнение: ${escape(spec.summaryHeadline)}</p><table><thead><tr>${headHtml}</tr></thead><tbody>${rows}</tbody></table>`;
}

function renderSpecSummaryHtml(specSummary) {
  const safeSpec = sanitizeSpecSummary(specSummary);
  const spec = formatSpecDetailsSpec(safeSpec);
  if (!spec) return "";
  const headHtml = `<p class="meta">${escape(spec.headline)}</p>`;
  if (!spec.items.length) return headHtml;
  const rows = spec.items
    .map((entry) => `<dt>${escape(entry.label)}</dt><dd${entry.mono ? ' class="mono"' : ""}>${escape(entry.value)}</dd>`)
    .join("");
  return `${headHtml}<details class="diag"><summary>${escape(spec.detailsTitle)}</summary><dl class="diag-grid">${rows}</dl></details>`;
}

export function toHtml(report) {
  const assets = Array.isArray(report?.assets) ? report.assets : [];
  const allFindings = Array.isArray(report?.findings) ? report.findings : [];
  const allChecks = Array.isArray(report?.checks) ? report.checks : [];

  const sevOrder = Object.keys(SEVERITIES);
  const sevCounts = Object.fromEntries(sevOrder.map((k) => [k, 0]));
  const statusOrder = Object.keys(STATUSES);
  const statusCounts = Object.fromEntries(statusOrder.map((k) => [k, 0]));
  const owaspCounts = new Map();
  for (const item of allFindings) {
    if (!item || typeof item !== "object") continue;
    if (Object.hasOwn(sevCounts, item.severity)) {
      sevCounts[item.severity] += 1;
    }
    if (Object.hasOwn(statusCounts, item.status)) {
      statusCounts[item.status] += 1;
    }
    const cleanOwasp = sanitizeFindingTag(item.owasp_api, 48);
    if (cleanOwasp) owaspCounts.set(cleanOwasp, (owaspCounts.get(cleanOwasp) || 0) + 1);
  }
  const sevBreakdown = sevOrder
    .filter((k) => sevCounts[k] > 0)
    .map((k) => `${SEVERITIES[k]}: ${sevCounts[k]}`)
    .join(" · ");
  const statusBreakdown = statusOrder
    .filter((k) => statusCounts[k] > 0)
    .map((k) => `${STATUSES[k]}: ${statusCounts[k]}`)
    .join(" · ");
  const owaspBreakdown = Array.from(owaspCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 6)
    .map(([tag, n]) => `${tag}: ${n}`)
    .join(" · ");
  const generatedAt = formatHtmlTimestamp(new Date().toISOString());
  const summaryStatsParts = [
    `Сформирован: ${escape(generatedAt)}`,
    `Активов: ${assets.length}`,
    `Находок: ${allFindings.length}`,
    `Проверок: ${allChecks.length}`,
    sevBreakdown ? `По критичности: ${escape(sevBreakdown)}` : "",
    statusBreakdown ? `По статусам: ${escape(statusBreakdown)}` : "",
    owaspBreakdown ? `OWASP API: ${escape(owaspBreakdown)}` : "",
  ].filter(Boolean);
  const summaryBannerHtml = `<p class="meta">${summaryStatsParts.join(" · ")}</p>`;

  const severityRank = (sev) => {
    const idx = sevOrder.indexOf(sev);
    return idx === -1 ? sevOrder.length : idx;
  };

  const sections = assets.map((asset) => {
    const findings = allFindings
      .filter((item) => item && item.assetId === asset.id)
      .slice()
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    const findingRows = findings.map((item) => {
      const method = sanitizeCheckMethod(item.method || "");
      const targetUrl = sanitizeNonSecretUrl(item.target_url || "");
      const sevKey = Object.hasOwn(SEVERITIES, item.severity) ? item.severity : "info";
      const sevLabel = SEVERITIES[item.severity] || item.severity || "info";
      const statusLabel = STATUSES[item.status] || item.status || "open";
      const sourceLabel = SOURCES[item.source] || item.source || "";
      const tags = [
        `<span class="tag tag-sev sev-${escape(sevKey)}">${escape(sevLabel)}</span>`,
        `<span class="tag">${escape(statusLabel)}</span>`,
        sourceLabel ? `<span class="tag">${escape(sourceLabel)}</span>` : "",
        `<span class="tag mono">${escape(item.rule || "UNKNOWN")}</span>`,
        ...renderClassificationTagsHtml({ owaspApi: item.owasp_api, cwe: item.cwe }),
        method ? `<span class="tag mono">${escape(method)}</span>` : "",
      ].filter(Boolean).join(" ");
      const targetHtml = targetUrl ? `<p class="meta mono">${escape(targetUrl)}</p>` : "";
      const recHtml = item.recommendation ? `<p>${escape(item.recommendation)}</p>` : "";
      return `<article><h4>${escape(item.title || item.rule || "Находка")}</h4><p class="tags">${tags}</p>${targetHtml}<pre>${escape(item.evidence || "")}</pre>${recHtml}</article>`;
    }).join("");

    const checks = allChecks.filter((item) => item.assetId === asset.id).slice().reverse();
    const checkRows = checks.map((chk) => {
      const kindLabel = CHECKS[chk.kind]?.[0] || chk.kind || "";
      const method = sanitizeCheckMethod(chk.method || "");
      const outcomes = sanitizeCheckOutcomes(chk.outcomes);
      const outcomeHtml = outcomes.length
        ? `<ul>${outcomes.map((o) => {
            const entry = formatOutcomeSummaryEntry(o);
            const detailPart = entry.detail ? ` · ${escape(entry.detail)}` : "";
            const tagBadges = renderClassificationTagsHtml({ owaspApi: entry.owaspApi, cwe: entry.cwe });
            const tagSuffix = tagBadges.length ? ` ${tagBadges.join(" ")}` : "";
            return `<li><div><strong>${escape(entry.scenarioLabel)}</strong>: ${escape(entry.statusMeta.label)}${detailPart}${tagSuffix}</div>${renderDiagnosticsHtml(entry.diagnostics)}</li>`;
          }).join("")}</ul>`
        : "";
      const cmpHtml = renderComparisonHtml(chk.comparison);
      const specHtml = renderSpecSummaryHtml(chk.spec_summary);
      const formattedAt = formatHtmlTimestamp(chk.at);
      const headerParts = [
        formattedAt ? escape(formattedAt) : "",
        escape(kindLabel),
        method ? `<span class="mono">${escape(method)}</span>` : "",
        `Срабатываний: ${escape(Number.isInteger(chk.count) ? chk.count : 0)}`,
        chk.summary ? escape(chk.summary) : "",
      ].filter(Boolean).join(" · ");
      return `<article class="check-item"><p class="check-head">${headerParts}</p>${specHtml}${cmpHtml}${outcomeHtml}</article>`;
    }).join("");

    return `<section><h2>${escape(asset.name)}</h2><p>${escape(asset.scope || "")}</p><h3>Находки (${findings.length})</h3>${findingRows || "<p>Находок нет.</p>"}<h3>История проверок (${checks.length})</h3>${checkRows || "<p>Проверок пока нет.</p>"}</section>`;
  }).join("");

  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Отчёт аудита</title><style>body{font:16px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;color:#17212b;background:#fff}section{border-top:1px solid #ccc;padding:1rem 0}article{padding:.75rem 0;border-top:1px solid #eee}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:.75rem;border-radius:6px}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}.tags{display:flex;flex-wrap:wrap;gap:.35rem;margin:.35rem 0}.tag{display:inline-block;padding:.1rem .45rem;border:1px solid #cbd5e1;border-radius:4px;font-size:.82rem;background:#f8fafc}.tag-sev{font-weight:600}.sev-critical{border-color:#b91c1c;color:#991b1b;background:#fee2e2}.sev-high{border-color:#c2410c;color:#9a3412;background:#ffedd5}.sev-medium{border-color:#b45309;color:#92400e;background:#fef3c7}.sev-low{border-color:#0369a1;color:#075985;background:#e0f2fe}.sev-info{border-color:#64748b;color:#334155;background:#f1f5f9}.tag-owasp{border-color:#0284c7;color:#0369a1;background:#e0f2fe}.meta{font-size:.9rem;color:#475569;overflow-wrap:anywhere}.diag{margin:.4rem 0;padding:.45rem .65rem;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px}.diag summary{cursor:pointer;font-weight:600;font-size:.88rem}.diag-grid{display:grid;grid-template-columns:auto 1fr;gap:.25rem .75rem;margin:.5rem 0 0;font-size:.86rem}.diag-grid dt{font-weight:600;color:#475569}.diag-grid dd{margin:0;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;margin:.5rem 0;font-size:.88rem}th,td{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left;overflow-wrap:anywhere}th{background:#f1f5f9}@media print{@page{margin:14mm}body{margin:0;max-width:none;font-size:11pt;color:#000}article,pre,table,.diag{break-inside:avoid;page-break-inside:avoid}pre,.diag,th,.tag{background:#fff !important}}</style></head><body><h1>Отчёт аудита</h1>${summaryBannerHtml}${sections}</body></html>`;
}
