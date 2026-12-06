export function toSarif(report) {
  const rules = [...new Set(report.findings.map((item) => item.rule))].map((id) => ({ id }));
  const levels = { critical: "error", high: "error", medium: "warning", low: "note", info: "none" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Qwen Defensive Assessment", rules } },
      results: report.findings.map((item) => ({
        ruleId: item.rule,
        level: levels[item.severity],
        message: { text: `${item.title}\n${item.evidence}` },
        properties: {
          asset: report.assets.find((asset) => asset.id === item.assetId)?.name || "",
          status: item.status,
          recommendation: item.recommendation,
        },
      })),
    }],
  };
}

const escape = (value) => String(value).replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);

export function toHtml(report) {
  const sections = report.assets.map((asset) => {
    const findings = report.findings.filter((item) => item.assetId === asset.id);
    const rows = findings.map((item) => `<article><h3>${escape(item.title)}</h3><p>${escape(item.severity)} · ${escape(item.status)} · ${escape(item.rule)}</p><pre>${escape(item.evidence)}</pre><p>${escape(item.recommendation)}</p></article>`).join("");
    return `<section><h2>${escape(asset.name)}</h2><p>${escape(asset.scope)}</p>${rows || "<p>Находок нет.</p>"}</section>`;
  }).join("");
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Отчёт аудита</title><style>body{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#17212b}section{border-top:1px solid #ccc;padding:1rem 0}article{padding:.75rem 0;border-top:1px solid #eee}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f6f8;padding:.75rem}</style></head><body><h1>Отчёт аудита</h1>${sections}</body></html>`;
}
