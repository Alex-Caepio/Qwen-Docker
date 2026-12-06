import {
  ACTIVE_SCENARIOS,
  CHECKS,
  SEVERITIES,
  SOURCES,
  STATUSES,
  buildDiagnosticsDetailItems,
  formatComparisonSummary,
  formatDiagnosticsSummary,
  formatSpecSummaryText,
  getAssessmentResultStatusMeta,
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

  const ruleMap = new Map();
  for (const item of validFindings) {
    const ruleId = String(item.rule || "UNKNOWN").trim() || "UNKNOWN";
    let entry = ruleMap.get(ruleId);
    if (!entry) {
      const shortDesc = typeof item.title === "string" && item.title.trim() ? item.title.trim() : ruleId;
      entry = {
        id: ruleId,
        shortDescription: shortDesc,
        tags: new Set(),
      };
      ruleMap.set(ruleId, entry);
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
    };
    if (entry.tags.size > 0) {
      descriptor.properties = { tags: Array.from(entry.tags) };
    }
    return descriptor;
  });

  const levels = { critical: "error", high: "error", medium: "warning", low: "note", info: "none" };
  const results = validFindings.map((item) => {
    const ruleId = String(item.rule || "UNKNOWN").trim() || "UNKNOWN";
    const assetName = assetNameById.get(item.assetId) || "";
    const rawSeverity = typeof item.severity === "string" ? item.severity.trim().toLowerCase() : "";
    const props = {
      asset: assetName,
      status: typeof item.status === "string" ? item.status : "",
      recommendation: typeof item.recommendation === "string" ? item.recommendation : "",
      source: typeof item.source === "string" ? item.source : "",
    };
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

    const titleText = typeof item.title === "string" ? item.title.trim() : "";
    const evidenceText = typeof item.evidence === "string" ? item.evidence.trim() : "";
    const messageText = [titleText, evidenceText].filter(Boolean).join("\n") || ruleId;
    const artifactUri =
      targetUrl ||
      (assetName && /^https?:\/\//i.test(assetName)
        ? sanitizeNonSecretUrl(assetName) || assetName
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
        ...(chk.summary ? { summary: String(chk.summary).slice(0, 300) } : {}),
        ...(outcomes.length ? { outcomes } : {}),
        ...(comparison?.length ? { comparison } : {}),
        ...(specSummary ? { spec_summary: specSummary } : {}),
      };
    });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Qwen Defensive Assessment", rules } },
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
  const items = buildDiagnosticsDetailItems(diag);
  if (!items.length) return "";
  const summaryText = formatDiagnosticsSummary(diag);
  const rows = items
    .map((entry) => `<dt>${escape(entry.label)}</dt><dd${entry.mono ? ' class="mono"' : ""}>${escape(entry.value)}</dd>`)
    .join("");
  return `<details class="diag"><summary>Диагностика${summaryText ? `: ${escape(summaryText)}` : ""}</summary><dl class="diag-grid">${rows}</dl></details>`;
}

function renderComparisonHtml(comparison) {
  const safeCmp = sanitizeComparison(comparison);
  if (!safeCmp?.length) return "";
  const summaryText = formatComparisonSummary(safeCmp);
  const rows = safeCmp
    .map(
      (entry, idx) =>
        `<tr><td>${escape(entry.role || `Запись ${idx + 1}`)}</td><td class="mono">${escape(entry.method || "—")}</td><td class="mono">${escape(entry.url || "—")}</td><td class="mono">${escape(Number.isInteger(entry.status) ? entry.status : "—")}</td><td class="mono">${escape(Number.isInteger(entry.bytes) ? entry.bytes : "—")}</td><td class="mono">${escape(entry.sha256 ? entry.sha256.slice(0, 12) : "—")}</td></tr>`
    )
    .join("");
  return `<p class="meta">Сравнение: ${escape(summaryText)}</p><table><thead><tr><th>Роль</th><th>Метод</th><th>URL</th><th>HTTP</th><th>Байт</th><th>SHA-256</th></tr></thead><tbody>${rows}</tbody></table>`;
}

export function toHtml(report) {
  const assets = Array.isArray(report?.assets) ? report.assets : [];
  const allFindings = Array.isArray(report?.findings) ? report.findings : [];
  const allChecks = Array.isArray(report?.checks) ? report.checks : [];

  const sections = assets.map((asset) => {
    const findings = allFindings.filter((item) => item.assetId === asset.id);
    const findingRows = findings.map((item) => {
      const owaspApi = sanitizeFindingTag(item.owasp_api, 48);
      const cwe = sanitizeFindingTag(item.cwe, 48);
      const method = sanitizeCheckMethod(item.method || "");
      const targetUrl = sanitizeNonSecretUrl(item.target_url || "");
      const sevLabel = SEVERITIES[item.severity] || item.severity;
      const statusLabel = STATUSES[item.status] || item.status;
      const sourceLabel = SOURCES[item.source] || item.source || "";
      const tags = [
        `<span class="tag">${escape(sevLabel)}</span>`,
        `<span class="tag">${escape(statusLabel)}</span>`,
        sourceLabel ? `<span class="tag">${escape(sourceLabel)}</span>` : "",
        `<span class="tag mono">${escape(item.rule)}</span>`,
        owaspApi ? `<span class="tag tag-owasp mono">${escape(owaspApi)}</span>` : "",
        cwe ? `<span class="tag mono">${escape(cwe)}</span>` : "",
        method ? `<span class="tag mono">${escape(method)}</span>` : "",
      ].filter(Boolean).join(" ");
      const targetHtml = targetUrl ? `<p class="meta mono">${escape(targetUrl)}</p>` : "";
      const recHtml = item.recommendation ? `<p>${escape(item.recommendation)}</p>` : "";
      return `<article><h4>${escape(item.title)}</h4><p class="tags">${tags}</p>${targetHtml}<pre>${escape(item.evidence)}</pre>${recHtml}</article>`;
    }).join("");

    const checks = allChecks.filter((item) => item.assetId === asset.id).slice().reverse();
    const checkRows = checks.map((chk) => {
      const kindLabel = CHECKS[chk.kind]?.[0] || chk.kind || "";
      const method = sanitizeCheckMethod(chk.method || "");
      const outcomes = sanitizeCheckOutcomes(chk.outcomes);
      const outcomeHtml = outcomes.length
        ? `<ul>${outcomes.map((o) => {
            const scenLabel = ACTIVE_SCENARIOS[o.scenario] || o.scenario;
            const stLabel = getAssessmentResultStatusMeta(o.status).label;
            const detailPart = o.detail ? ` · ${escape(o.detail)}` : "";
            const owaspPart = o.diagnostics?.owasp_api ? ` <span class="tag tag-owasp mono">${escape(o.diagnostics.owasp_api)}</span>` : "";
            const cwePart = o.diagnostics?.cwe ? ` <span class="tag mono">${escape(o.diagnostics.cwe)}</span>` : "";
            return `<li><div><strong>${escape(scenLabel)}</strong>: ${escape(stLabel)}${detailPart}${owaspPart}${cwePart}</div>${renderDiagnosticsHtml(o.diagnostics)}</li>`;
          }).join("")}</ul>`
        : "";
      const cmpHtml = renderComparisonHtml(chk.comparison);
      const specSummary = sanitizeSpecSummary(chk.spec_summary);
      const specHtml = specSummary ? `<p class="meta">${escape(formatSpecSummaryText(specSummary))}</p>` : "";
      const headerParts = [
        chk.at ? escape(chk.at) : "",
        escape(kindLabel),
        method ? `<span class="mono">${escape(method)}</span>` : "",
        `Срабатываний: ${escape(Number.isInteger(chk.count) ? chk.count : 0)}`,
        chk.summary ? escape(chk.summary) : "",
      ].filter(Boolean).join(" · ");
      return `<article class="check-item"><p class="check-head">${headerParts}</p>${specHtml}${cmpHtml}${outcomeHtml}</article>`;
    }).join("");

    return `<section><h2>${escape(asset.name)}</h2><p>${escape(asset.scope || "")}</p><h3>Находки (${findings.length})</h3>${findingRows || "<p>Находок нет.</p>"}<h3>История проверок (${checks.length})</h3>${checkRows || "<p>Проверок пока нет.</p>"}</section>`;
  }).join("");

  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Отчёт аудита</title><style>body{font:16px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;color:#17212b}section{border-top:1px solid #ccc;padding:1rem 0}article{padding:.75rem 0;border-top:1px solid #eee}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:.75rem;border-radius:6px}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}.tags{display:flex;flex-wrap:wrap;gap:.35rem;margin:.35rem 0}.tag{display:inline-block;padding:.1rem .45rem;border:1px solid #cbd5e1;border-radius:4px;font-size:.82rem;background:#f8fafc}.tag-owasp{border-color:#0284c7;color:#0369a1;background:#e0f2fe}.meta{font-size:.9rem;color:#475569;overflow-wrap:anywhere}.diag{margin:.4rem 0;padding:.45rem .65rem;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px}.diag summary{cursor:pointer;font-weight:600;font-size:.88rem}.diag-grid{display:grid;grid-template-columns:auto 1fr;gap:.25rem .75rem;margin:.5rem 0 0;font-size:.86rem}.diag-grid dt{font-weight:600;color:#475569}.diag-grid dd{margin:0;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;margin:.5rem 0;font-size:.88rem}th,td{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left;overflow-wrap:anywhere}th{background:#f1f5f9}</style></head><body><h1>Отчёт аудита</h1>${sections}</body></html>`;
}
