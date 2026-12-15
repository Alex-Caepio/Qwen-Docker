"""Bounded JSON compaction and pre-truncation redaction for assessment outputs."""

from __future__ import annotations

import json

from qwen_client import config as _config
from qwen_client.config import TOOL_OUTPUT_MAX_CHARS
from qwen_client.redaction import redact_payload_strings

_INITIAL_TOOL_OUTPUT_MAX_CHARS = TOOL_OUTPUT_MAX_CHARS

_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _clip_str(val: object, max_len: int) -> str:
    text = str(val or "")
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return text[: max_len - 1] + "…"


def _finding_severity_rank(item: object) -> int:
    if not isinstance(item, dict):
        return 0
    sev = str(item.get("severity") or "").strip().lower()
    return _SEVERITY_RANK.get(sev, 0)


def _pop_lowest_severity_finding(findings: list, count: int = 1) -> None:
    """Remove up to `count` lowest-severity findings (breaking ties toward the tail)."""
    n = min(count, len(findings))
    if n <= 0:
        return
    if n == 1:
        drop_idx = min(
            range(len(findings)),
            key=lambda idx: (_finding_severity_rank(findings[idx]), -idx),
        )
        findings.pop(drop_idx)
        return
    drop_order = sorted(
        range(len(findings)),
        key=lambda idx: (_finding_severity_rank(findings[idx]), -idx),
    )
    drop_set = set(drop_order[:n])
    findings[:] = [item for idx, item in enumerate(findings) if idx not in drop_set]


def _compact_summary_dict(val: object, *, str_len: int = 64, list_limit: int = 4) -> object:
    """Keep compact scalar/short-list counters for spec_summary/comparison under tight tiers."""
    if isinstance(val, dict):
        compact: dict = {}
        for k, v in val.items():
            if not isinstance(k, str):
                continue
            if isinstance(v, (int, float, bool)) or v is None:
                compact[k] = v
            elif isinstance(v, str) and v.strip():
                compact[k] = _clip_str(v.strip(), str_len)
            elif isinstance(v, list):
                short = [
                    _clip_str(item.strip(), str_len)
                    for item in v[:list_limit]
                    if isinstance(item, str) and item.strip()
                ]
                if short:
                    compact[k] = short
                elif v:
                    compact[f"{k}_count"] = len(v)
        return compact
    if isinstance(val, list):
        return [
            _clip_str(item.strip(), str_len) if isinstance(item, str) else item
            for item in val[:list_limit]
            if isinstance(item, (str, int, float, bool))
        ]
    return val


def _compact_diagnostics(
    raw_diag: object,
    *,
    path_len: int,
    key_limit: int,
    key_str_len: int,
    keep_content_type: bool,
    keep_empty_lists: bool,
) -> dict | None:
    if not isinstance(raw_diag, dict):
        return None
    out: dict = {}
    if isinstance(raw_diag.get("method"), str):
        out["method"] = _clip_str(raw_diag["method"], 32)
    if isinstance(raw_diag.get("path"), str):
        out["path"] = _clip_str(raw_diag["path"], path_len)
    if "status" in raw_diag:
        st = raw_diag["status"]
        if st is None or (isinstance(st, int) and not isinstance(st, bool)):
            out["status"] = st
    if (
        keep_content_type
        and isinstance(raw_diag.get("content_type"), str)
        and raw_diag["content_type"]
    ):
        out["content_type"] = _clip_str(raw_diag["content_type"], 64)
    for int_key in ("bytes", "duration_ms"):
        val = raw_diag.get(int_key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            out[int_key] = val
    for tag_key in ("owasp_api", "cwe"):
        val = raw_diag.get(tag_key)
        if isinstance(val, str) and val.strip():
            out[tag_key] = _clip_str(val.strip(), 32)
    raw_bvp = raw_diag.get("baseline_vs_probe")
    if isinstance(raw_bvp, dict):
        bvp_out: dict = {}
        for st_key in ("baseline_status", "probe_status"):
            if st_key in raw_bvp:
                val = raw_bvp[st_key]
                if val is None or (isinstance(val, int) and not isinstance(val, bool)):
                    bvp_out[st_key] = val
        for b_key in ("baseline_bytes", "probe_bytes"):
            val = raw_bvp.get(b_key)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                bvp_out[b_key] = val
        for list_key, count_key in (
            ("added_keys", "added_count"),
            ("removed_keys", "removed_count"),
            ("changed_keys", "changed_count"),
        ):
            raw_list = raw_bvp.get(list_key)
            if not isinstance(raw_list, list):
                continue
            clean_keys = [
                _clip_str(k.strip(), key_str_len)
                for k in raw_list
                if isinstance(k, str) and k.strip()
            ]
            if key_limit > 0:
                if clean_keys:
                    bvp_out[list_key] = clean_keys[:key_limit]
                    if len(clean_keys) > key_limit:
                        bvp_out[count_key] = len(clean_keys)
                elif keep_empty_lists:
                    bvp_out[list_key] = []
            elif clean_keys:
                bvp_out[count_key] = len(clean_keys)
        if bvp_out:
            out["baseline_vs_probe"] = bvp_out
    return out or None


def _compact_assessment_items(
    payload: dict,
    *,
    detail_len: int,
    evidence_len: int,
    rec_len: int,
    title_len: int,
    drop_extras: bool,
    keep_summaries: bool = True,
    diag_path_len: int = 140,
    diag_key_limit: int = 8,
    diag_key_str_len: int = 40,
    diag_keep_ct: bool = True,
    diag_keep_empty_lists: bool = True,
) -> dict:
    out: dict = {}
    for key in ("requests", "method", "version", "status", "error", "truncated"):
        if key in payload:
            out[key] = payload[key]
    if "error" in out and isinstance(out["error"], str):
        out["error"] = _clip_str(out["error"], max(120, evidence_len))
    if not drop_extras or keep_summaries:
        for extra_key in ("spec_summary", "comparison"):
            if extra_key in payload:
                val = payload[extra_key]
                if not drop_extras:
                    if isinstance(val, dict):
                        trimmed = dict(val)
                        for lk in ("server_urls", "version_prefixes"):
                            if isinstance(trimmed.get(lk), list):
                                trimmed[lk] = trimmed[lk][:5]
                        out[extra_key] = trimmed
                    elif isinstance(val, list):
                        out[extra_key] = val[:6]
                    else:
                        out[extra_key] = val
                else:
                    compacted = _compact_summary_dict(val)
                    if compacted:
                        out[extra_key] = compacted
    if isinstance(payload.get("results"), list):
        compact_results = []
        for item in payload["results"]:
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            if "detail" in entry:
                entry["detail"] = _clip_str(entry["detail"], detail_len)
            if "diagnostics" in entry:
                compact_diag = _compact_diagnostics(
                    entry["diagnostics"],
                    path_len=diag_path_len,
                    key_limit=diag_key_limit,
                    key_str_len=diag_key_str_len,
                    keep_content_type=diag_keep_ct,
                    keep_empty_lists=diag_keep_empty_lists,
                )
                if compact_diag is not None:
                    entry["diagnostics"] = compact_diag
                else:
                    entry.pop("diagnostics", None)
            compact_results.append(entry)
        out["results"] = compact_results
    if isinstance(payload.get("findings"), list):
        compact_findings = []
        for item in payload["findings"]:
            if not isinstance(item, dict):
                continue
            entry = dict(item)
            if "title" in entry:
                entry["title"] = _clip_str(entry["title"], title_len)
            if "evidence" in entry:
                entry["evidence"] = _clip_str(entry["evidence"], evidence_len)
            if "recommendation" in entry:
                if rec_len <= 0:
                    entry.pop("recommendation", None)
                else:
                    entry["recommendation"] = _clip_str(entry["recommendation"], rec_len)
            for tag_key in ("owasp_api", "cwe"):
                if tag_key in entry:
                    tag_val = entry[tag_key]
                    if isinstance(tag_val, str) and tag_val.strip():
                        entry[tag_key] = _clip_str(tag_val.strip(), 32)
                    else:
                        entry.pop(tag_key, None)
            compact_findings.append(entry)
        out["findings"] = compact_findings
    for key, val in payload.items():
        if key not in out and key not in (
            "spec_summary",
            "comparison",
            "results",
            "findings",
        ):
            if isinstance(val, str):
                out[key] = _clip_str(val, evidence_len)
            elif isinstance(val, (int, float, bool)) or val is None:
                out[key] = val
            elif not drop_extras and isinstance(val, (dict, list)):
                out[key] = val
    return out


_COMPACT_TIERS = (
    dict(
        detail_len=180,
        evidence_len=280,
        rec_len=160,
        title_len=120,
        drop_extras=False,
        keep_summaries=True,
        diag_path_len=140,
        diag_key_limit=8,
        diag_key_str_len=40,
        diag_keep_ct=True,
        diag_keep_empty_lists=True,
    ),
    dict(
        detail_len=100,
        evidence_len=140,
        rec_len=90,
        title_len=90,
        drop_extras=True,
        keep_summaries=True,
        diag_path_len=96,
        diag_key_limit=4,
        diag_key_str_len=32,
        diag_keep_ct=False,
        diag_keep_empty_lists=False,
    ),
    dict(
        detail_len=60,
        evidence_len=80,
        rec_len=0,
        title_len=60,
        drop_extras=True,
        keep_summaries=True,
        diag_path_len=64,
        diag_key_limit=2,
        diag_key_str_len=24,
        diag_keep_ct=False,
        diag_keep_empty_lists=False,
    ),
    dict(
        detail_len=40,
        evidence_len=60,
        rec_len=0,
        title_len=50,
        drop_extras=True,
        keep_summaries=False,
        diag_path_len=48,
        diag_key_limit=0,
        diag_key_str_len=20,
        diag_keep_ct=False,
        diag_keep_empty_lists=False,
    ),
)


def bounded_assessment_json(
    payload: dict,
    *,
    max_chars: int | None = None,
    extra_secrets=(),
) -> str:
    """Redact secrets and serialize payload cleanly at JSON boundaries within max_chars."""
    secret_tuple = tuple(
        dict.fromkeys(s for s in (extra_secrets or ()) if isinstance(s, str) and s)
    )
    payload = redact_payload_strings(payload, extra_secrets=secret_tuple)
    limit = max(
        64,
        _config.resolve_tool_output_max_chars(
            max_chars,
            local_value=TOOL_OUTPUT_MAX_CHARS,
            local_initial=_INITIAL_TOOL_OUTPUT_MAX_CHARS,
        ),
    )
    default_json = json.dumps(payload, ensure_ascii=False)
    if len(default_json) <= limit:
        return default_json

    compact_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(compact_json) <= limit:
        return compact_json

    def _dump(obj: dict) -> str:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    orig_results_total = (
        len(payload["results"]) if isinstance(payload.get("results"), list) else 0
    )
    orig_findings_total = (
        len(payload["findings"]) if isinstance(payload.get("findings"), list) else 0
    )

    for params in _COMPACT_TIERS:
        cand = _compact_assessment_items(payload, **params)
        cand_str = _dump(cand)
        if len(cand_str) <= limit:
            return cand_str

    cand = _compact_assessment_items(payload, **_COMPACT_TIERS[-1])
    cand["truncated"] = True
    if orig_findings_total:
        cand["findings_total"] = orig_findings_total
    if orig_results_total:
        cand["results_total"] = orig_results_total

    def _trim_list_by_batch(key: str, pop_fn) -> str | None:
        items = cand.get(key)
        while isinstance(items, list) and items:
            s = _dump(cand)
            if len(s) <= limit:
                return s
            over = len(s) - limit
            batch = max(1, min(len(items), (len(items) * over) // (2 * max(len(s), 1))))
            pop_fn(items, batch)
        s = _dump(cand)
        return s if len(s) <= limit else None

    trimmed_f = _trim_list_by_batch("findings", _pop_lowest_severity_finding)
    if trimmed_f is not None:
        return trimmed_f

    trimmed_r = _trim_list_by_batch(
        "results",
        lambda items, cnt: items.__delitem__(slice(-cnt, None)),
    )
    if trimmed_r is not None:
        return trimmed_r

    minimal: dict = {"truncated": True}
    if "requests" in payload and isinstance(payload["requests"], int):
        minimal["requests"] = payload["requests"]
    if orig_results_total or isinstance(payload.get("results"), list):
        minimal["results"] = []
        minimal["results_total"] = orig_results_total
    if orig_findings_total or isinstance(payload.get("findings"), list):
        minimal["findings"] = []
        minimal["findings_total"] = orig_findings_total
    for drop_key in ("results", "findings", "results_total", "findings_total", "requests"):
        if len(_dump(minimal)) <= limit:
            break
        minimal.pop(drop_key, None)
    if (
        isinstance(payload.get("error"), str)
        and payload["error"]
        and len(_dump({**minimal, "error": ""})) <= limit
    ):
        err_text = payload["error"]
        lo, hi = 0, len(err_text)
        best_err = ""
        while lo <= hi:
            mid = (lo + hi) // 2
            cand_err = _clip_str(err_text, mid)
            cand_obj = {**minimal, "error": cand_err}
            if len(_dump(cand_obj)) <= limit:
                best_err = cand_err
                lo = mid + 1
            else:
                hi = mid - 1
        minimal["error"] = best_err
    out = _dump(minimal)
    if len(out) <= limit:
        return out
    return _dump({"truncated": True})[:limit]


__all__ = [
    "bounded_assessment_json",
]
