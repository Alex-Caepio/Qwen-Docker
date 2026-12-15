"""Offline, pure-stdlib ingestion of structured scanner JSON/JSONL (nuclei, ffuf, httpx)."""

from __future__ import annotations

import json
import re
from urllib.parse import SplitResult, parse_qsl, urlencode, urlunsplit

from qwen_common import (
    is_sensitive_query_key,
    redact_secret,
    redact_url_credentials,
    split_http_url,
)

from .constants import EXTRA_RULE_CLASSIFICATION, MAX_SCAN_INGEST_BYTES
from .probe_diagnostics import build_finding
from .scope_policy import (
    AssessmentInputError,
    ScopePolicy,
    parse_scope_policy,
    target_in_scope,
    validate_target_ip_literal,
)

SUPPORTED_SCAN_TOOLS = ("auto", "nuclei", "ffuf", "httpx")
MAX_SCAN_FINDINGS = 200
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_SENSITIVE_DISCOVERY_KEYWORDS = (
    ".git",
    ".env",
    ".svn",
    ".hg",
    "backup",
    ".bak",
    ".sql",
    "swagger",
    "openapi",
    "api-docs",
    "actuator",
    "graphql",
    "graphiql",
    "phpinfo",
    "admin",
    "debug",
    "metrics",
    "heapdump",
    "console",
    "config",
)
_NUCLEI_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def _clean_line(text: object, *, limit: int = 240, secrets: tuple[str, ...] = ()) -> str:
    cleaned = " ".join(str(text or "").split())
    if secrets and cleaned:
        cleaned = redact_secret(cleaned, extra_secrets=secrets)
    if limit > 0 and len(cleaned) > limit:
        return cleaned[: max(1, limit - 3)].rstrip() + "..."
    return cleaned


def _mask_url_secrets(raw_url: str, secrets: tuple[str, ...]) -> str:
    redacted = redact_url_credentials(raw_url.strip())
    sp, err_code, _ = split_http_url(
        redacted,
        allow_about_blank=False,
        allow_userinfo=False,
        allow_fragment=False,
        require_safe_path=False,
    )
    if err_code is not None or sp is None or not sp.hostname:
        return redact_secret(redacted, extra_secrets=secrets)[:512]
    masked_query = ""
    if sp.query:
        pairs = []
        for k, v in parse_qsl(sp.query, keep_blank_values=True):
            pairs.append((k, "<redacted>" if is_sensitive_query_key(k) else v))
        masked_query = urlencode(pairs)
    host = f"[{sp.hostname}]" if ":" in sp.hostname else sp.hostname
    netloc = host + (f":{sp.port}" if sp.port else "")
    safe = urlunsplit((sp.scheme, netloc, sp.path or "/", masked_query, ""))
    return redact_secret(safe, extra_secrets=secrets)[:512]


def _resolve_scope_target(
    raw_target: object,
    policy: ScopePolicy,
    secrets: tuple[str, ...],
) -> tuple[SplitResult, str] | None:
    """Validate URL syntax, SCOPE.md allowlist/exclusions, and SSRF policy; return None when skipped."""
    if not isinstance(raw_target, str):
        return None
    candidate = raw_target.strip()
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        sp0, err0, _ = split_http_url(
            candidate,
            allow_about_blank=False,
            allow_userinfo=True,
            allow_fragment=True,
            require_safe_path=False,
        )
        if err0 is not None or sp0 is None or not sp0.hostname:
            return None
        host = f"[{sp0.hostname}]" if ":" in sp0.hostname else sp0.hostname
        netloc = host + (f":{sp0.port}" if sp0.port else "")
        clean_url = urlunsplit((sp0.scheme, netloc, sp0.path or "/", sp0.query, ""))
        parsed, err_code, _ = split_http_url(
            clean_url,
            allow_about_blank=False,
            allow_userinfo=False,
            allow_fragment=False,
            require_safe_path=False,
        )
        if err_code is not None or parsed is None:
            return None
        if not target_in_scope(parsed, policy):
            return None
        validate_target_ip_literal(parsed, policy)
    except (AssessmentInputError, ValueError):
        return None
    row_secrets = list(secrets)
    if sp0.password:
        row_secrets.append(sp0.password)
    if sp0.query:
        for qk, qv in parse_qsl(sp0.query, keep_blank_values=True):
            if qv and is_sensitive_query_key(qk):
                row_secrets.append(qv)
    return parsed, _mask_url_secrets(clean_url, tuple(dict.fromkeys(row_secrets)))


def _extract_cwe(raw_cls: object) -> str:
    if isinstance(raw_cls, dict):
        raw_cwe = raw_cls.get("cwe-id") or raw_cls.get("cwe_id") or raw_cls.get("cwe")
    else:
        raw_cwe = raw_cls
    candidates = raw_cwe if isinstance(raw_cwe, list) else ([raw_cwe] if raw_cwe else [])
    for item in candidates:
        m = _CWE_RE.search(str(item or ""))
        if m:
            return m.group(0).upper()
    return ""


def _infer_nuclei_classification(
    template_id: str, info: dict
) -> tuple[str, str]:
    cwe = _extract_cwe(info.get("classification"))
    tags_raw = info.get("tags")
    tags = (
        ",".join(str(t).lower() for t in tags_raw)
        if isinstance(tags_raw, list)
        else str(tags_raw or "").lower()
    )
    haystack = f"{template_id.lower()} {tags} {cwe.lower()}"
    if "ssrf" in haystack or "cwe-918" in haystack:
        return "API7:2023", cwe or "CWE-918"
    if any(tok in haystack for tok in ("jwt", "auth", "token", "session", "oauth", "cwe-287", "cwe-384")):
        return "API2:2023", cwe or "CWE-287"
    if any(tok in haystack for tok in ("idor", "bola", "cwe-639")):
        return "API1:2023", cwe or "CWE-639"
    if any(tok in haystack for tok in ("bfla", "privilege", "rbac", "cwe-285", "cwe-862")):
        return "API5:2023", cwe or "CWE-285"
    if any(tok in haystack for tok in ("ratelimit", "rate-limit", "dos", "cwe-770")):
        return "API4:2023", cwe or "CWE-770"
    if any(tok in haystack for tok in ("swagger", "openapi", "exposure", "panel", "git", "env", "backup", "cwe-538")):
        return "API9:2023", cwe or "CWE-200"
    if any(tok in haystack for tok in ("sqli", "xss", "ssti", "rce", "lfi", "xxe", "cors", "csp", "header", "cwe-89", "cwe-79")):
        return "API8:2023", cwe or "CWE-200"
    return EXTRA_RULE_CLASSIFICATION["scanner.nuclei"][0], cwe or EXTRA_RULE_CLASSIFICATION["scanner.nuclei"][1]


def _make_scanner_finding(
    *,
    rule: str,
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
    owasp_api: str,
    cwe: str,
    tool: str,
    safe_url: str,
    asset_id: str,
    extra: dict | None = None,
) -> dict:
    item = build_finding(
        rule,
        severity,
        title,
        evidence,
        recommendation,
        owasp_api=owasp_api,
        cwe=cwe,
    )
    item["source"] = "scan"
    item["tool"] = tool
    item["url"] = safe_url
    if asset_id:
        item["asset_id"] = asset_id
    if extra:
        for k, v in extra.items():
            item[k] = v
    return item


def _parse_json_or_jsonl(content: str) -> tuple[object | None, list[dict]]:
    stripped = content.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict):
                return doc, [doc]
            if isinstance(doc, list):
                return doc, [row for row in doc if isinstance(row, dict)]
        except ValueError:
            pass
    rows: list[dict] = []
    for line in content.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return None, rows


def _detect_tool(doc: object | None, rows: list[dict]) -> str:
    if isinstance(doc, dict) and isinstance(doc.get("results"), list):
        return "ffuf"
    for row in rows:
        if "template-id" in row or (isinstance(row.get("info"), dict) and any(k in row for k in ("matched-at", "url", "host"))):
            return "nuclei"
    for row in rows:
        if ("url" in row or "input" in row) and any(k in row for k in ("status_code", "status-code", "webserver", "tech")):
            return "httpx"
    raise AssessmentInputError(
        "Не удалось распознать формат вывода сканера (ожидается JSON/JSONL от nuclei, ffuf или httpx)."
    )


def parse_scan_output(
    tool: object,
    content: object,
    scope_text: str,
    *,
    asset_id: object = "",
    extra_secrets: tuple[str, ...] = (),
) -> dict:
    """Parse nuclei/ffuf/httpx scanner output offline, enforcing SCOPE.md and scrubbing secrets."""
    norm_tool = "auto" if tool in (None, "") else str(tool).strip().lower()
    if norm_tool not in SUPPORTED_SCAN_TOOLS:
        raise AssessmentInputError("Поддерживаются только инструменты auto, nuclei, ffuf и httpx.")
    if not isinstance(content, str) or not content.strip():
        raise AssessmentInputError("Передайте непустой вывод сканера в поле content.")
    if len(content.encode("utf-8")) > MAX_SCAN_INGEST_BYTES:
        raise AssessmentInputError(
            f"Размер вывода сканера превышает {MAX_SCAN_INGEST_BYTES // 1024} КиБ."
        )
    if asset_id is not None and not isinstance(asset_id, str):
        raise AssessmentInputError("Поле asset_id должно быть строкой.")
    clean_asset_id = _clean_line(asset_id, limit=128, secrets=extra_secrets)

    policy = parse_scope_policy(scope_text)
    doc, rows = _parse_json_or_jsonl(content)
    resolved_tool = _detect_tool(doc, rows) if norm_tool == "auto" else norm_tool

    findings: list[dict] = []
    parsed_items = 0
    skipped_out_of_scope = 0

    if resolved_tool == "ffuf":
        if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
            raise AssessmentInputError("Ожидался JSON-объект ffuf с массивом results.")
        for entry in doc["results"]:
            if not isinstance(entry, dict):
                continue
            parsed_items += 1
            resolved = _resolve_scope_target(entry.get("url"), policy, extra_secrets)
            if resolved is None:
                skipped_out_of_scope += 1
                continue
            parsed_url, safe_url = resolved
            if len(findings) >= MAX_SCAN_FINDINGS:
                continue
            raw_status = entry.get("status")
            status = int(raw_status) if isinstance(raw_status, int) and not isinstance(raw_status, bool) else 0
            length = entry.get("length")
            words = entry.get("words")
            path = parsed_url.path or "/"
            path_l = path.lower()
            is_sensitive_path = any(kw in path_l for kw in _SENSITIVE_DISCOVERY_KEYWORDS)
            if is_sensitive_path and 200 <= status < 300:
                sev = "medium"
            elif (200 <= status < 400) or status in (401, 403):
                sev = "low"
            else:
                sev = "info"
            owasp, cwe = EXTRA_RULE_CLASSIFICATION["scanner.ffuf"]
            stats_parts = [f"HTTP {status}"] if status else []
            if isinstance(length, int) and not isinstance(length, bool):
                stats_parts.append(f"bytes={length}")
            if isinstance(words, int) and not isinstance(words, bool):
                stats_parts.append(f"words={words}")
            findings.append(_make_scanner_finding(
                rule="scanner.ffuf",
                severity=sev,
                title=f"ffuf: найден маршрут { _clean_line(path, limit=96, secrets=extra_secrets) }",
                evidence=_clean_line(
                    f"ffuf discovery {safe_url} ({', '.join(stats_parts) or 'matched'})",
                    limit=500,
                    secrets=extra_secrets,
                ),
                recommendation="Проверьте необходимость публикации маршрута и убедитесь в наличии авторизации.",
                owasp_api=owasp,
                cwe=cwe,
                tool="ffuf",
                safe_url=safe_url,
                asset_id=clean_asset_id,
            ))

    elif resolved_tool == "nuclei":
        nuclei_rows = [
            r for r in rows
            if "template-id" in r or (isinstance(r.get("info"), dict) and any(k in r for k in ("matched-at", "url", "host")))
        ]
        if not nuclei_rows:
            raise AssessmentInputError("Не найдены записи формата nuclei JSON/JSONL.")
        for entry in nuclei_rows:
            parsed_items += 1
            raw_target = entry.get("matched-at") or entry.get("url") or entry.get("host")
            resolved = _resolve_scope_target(raw_target, policy, extra_secrets)
            if resolved is None:
                skipped_out_of_scope += 1
                continue
            parsed_url, safe_url = resolved
            if len(findings) >= MAX_SCAN_FINDINGS:
                continue
            tpl_id = _clean_line(entry.get("template-id") or "unknown-template", limit=96, secrets=extra_secrets)
            info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
            tpl_name = _clean_line(info.get("name") or tpl_id, limit=140, secrets=extra_secrets)
            raw_sev = str(info.get("severity") or "info").strip().lower()
            sev = raw_sev if raw_sev in _NUCLEI_SEVERITIES else "info"
            owasp, cwe = _infer_nuclei_classification(tpl_id, info)
            matcher = _clean_line(entry.get("matcher-name") or "", limit=64, secrets=extra_secrets)
            desc = _clean_line(info.get("description") or "", limit=220, secrets=extra_secrets)
            ev_parts = [f"template={tpl_id}", f"target={safe_url}"]
            if matcher:
                ev_parts.append(f"matcher={matcher}")
            if desc:
                ev_parts.append(desc)
            findings.append(_make_scanner_finding(
                rule="scanner.nuclei",
                severity=sev,
                title=f"nuclei: {tpl_name}",
                evidence=_clean_line("; ".join(ev_parts), limit=700, secrets=extra_secrets),
                recommendation="Подтвердите срабатывание вручную по текущему шаблону nuclei и устраните уязвимость.",
                owasp_api=owasp,
                cwe=cwe,
                tool="nuclei",
                safe_url=safe_url,
                asset_id=clean_asset_id,
                extra={"template_id": tpl_id},
            ))

    else:  # httpx
        httpx_rows = [
            r for r in rows
            if ("url" in r or "input" in r)
            and any(k in r for k in ("status_code", "status-code", "webserver", "tech", "title", "failed"))
        ]
        if not httpx_rows:
            raise AssessmentInputError("Не найдены записи формата httpx JSON/JSONL.")
        for entry in httpx_rows:
            raw_sc = entry.get("status_code") if "status_code" in entry else entry.get("status-code")
            sc = int(raw_sc) if isinstance(raw_sc, int) and not isinstance(raw_sc, bool) else None
            if entry.get("failed") is True and sc is None:
                continue
            parsed_items += 1
            raw_target = entry.get("url") or entry.get("input") or entry.get("host")
            resolved = _resolve_scope_target(raw_target, policy, extra_secrets)
            if resolved is None:
                skipped_out_of_scope += 1
                continue
            parsed_url, safe_url = resolved
            if len(findings) >= MAX_SCAN_FINDINGS:
                continue
            title_txt = _clean_line(entry.get("title") or "", limit=120, secrets=extra_secrets)
            server_txt = _clean_line(entry.get("webserver") or "", limit=80, secrets=extra_secrets)
            raw_tech = entry.get("tech")
            tech_list = (
                [_clean_line(t, limit=48, secrets=extra_secrets) for t in raw_tech[:8] if isinstance(t, str) and t.strip()]
                if isinstance(raw_tech, list)
                else []
            )
            combined_l = f"{parsed_url.path} {title_txt} {server_txt} {' '.join(tech_list)}".lower()
            if (sc is not None and sc >= 500) or any(kw in combined_l for kw in ("swagger", "openapi", "graphiql", "admin", "debug", "actuator")):
                sev = "low"
            else:
                sev = "info"
            owasp, cwe = EXTRA_RULE_CLASSIFICATION["scanner.httpx"]
            ev_parts = [f"httpx {safe_url}"]
            if sc is not None:
                ev_parts.append(f"HTTP {sc}")
            if title_txt:
                ev_parts.append(f"title={title_txt!r}")
            if server_txt:
                ev_parts.append(f"server={server_txt}")
            if tech_list:
                ev_parts.append(f"tech={','.join(tech_list)}")
            findings.append(_make_scanner_finding(
                rule="scanner.httpx",
                severity=sev,
                title=f"httpx: сервис {parsed_url.netloc}{parsed_url.path or '/'}",
                evidence=_clean_line("; ".join(ev_parts), limit=600, secrets=extra_secrets),
                recommendation="Проверьте инвентаризацию обнаруженного сервиса, заголовки и ограничения доступа.",
                owasp_api=owasp,
                cwe=cwe,
                tool="httpx",
                safe_url=safe_url,
                asset_id=clean_asset_id,
            ))

    if parsed_items == 0:
        raise AssessmentInputError("Не найдено ни одной валидной записи сканера для импорта.")

    return {
        "tool": resolved_tool,
        "parsed_items": parsed_items,
        "skipped_out_of_scope": skipped_out_of_scope,
        "findings": findings,
    }
