"""Pure-stdlib OpenAPI/Swagger parser, safe spec fetcher, and schema/inventory diffing."""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
from typing import Any
from urllib.parse import unquote, urlencode, urljoin, urlsplit, urlunsplit

from .assessment_runner import fetch_http, format_fetch_error, open_http_client
from .constants import DEFAULT_REQUEST_DEADLINE_SECONDS, JSON_ENVELOPE_KEYS, MAX_OPENAPI_BYTES
from .http_client import SSRFBlockedError
from .scope_policy import (
    AssessmentCancelled,
    AssessmentInputError,
    parse_scope_policy,
    scoped_ip_policy,
    target_in_scope,
    url_origin as _origin,
    validate_target_ip_literal,
    validate_target_url as _url,
)

try:  # Optional dependency; pure-stdlib YAML-subset parser works without PyYAML.
    import yaml as _pyyaml  # type: ignore
except ImportError:  # pragma: no cover - exercised when PyYAML is absent
    _pyyaml = None


_MAX_YAML_NODES = 25000
_MAX_YAML_DEPTH = 32
_MAX_YAML_ANCHORS = 32
_MAX_YAML_ALIASES = 64
_MAX_ENDPOINTS = 200
_MAX_RESPONSE_FIELDS = 2000
_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_VERSION_SEGMENT_RE = re.compile(r"/(v\d+(?:\.\d+)?)(?=/|$)", re.IGNORECASE)
_ENV_WRAPPERS = JSON_ENVELOPE_KEYS


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted YAML `#` comment from a single line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_yaml_kv(text: str) -> tuple[str, str] | None:
    """Split `key: value` outside quotes and flow brackets."""
    in_single = False
    in_double = False
    escaped = False
    brace_depth = 0
    bracket_depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                brace_depth += 1
            elif ch == "}" and brace_depth > 0:
                brace_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == ":" and brace_depth == 0 and bracket_depth == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    return text[:idx].strip(), text[idx + 1 :].strip()
    return None


def _unquote_yaml_scalar(text: str) -> tuple[str, bool]:
    """Return (unquoted_text, was_quoted)."""
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'"), True
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        out: list[str] = []
        i = 0
        escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "/": "/"}
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                out.append(escapes.get(nxt, nxt))
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out), True
    return text, False


def _split_flow_items(inner: str) -> list[str]:
    """Split comma-separated YAML flow items respecting quotes and nested brackets."""
    items: list[str] = []
    start = 0
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(inner):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "{[":
                depth += 1
            elif ch in "}]" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                items.append(inner[start:idx].strip())
                start = idx + 1
    tail = inner[start:].strip()
    if tail:
        items.append(tail)
    return items


class _YamlBudget:
    def __init__(self) -> None:
        self.nodes = 0
        self.anchors: dict[str, Any] = {}

    def step(self) -> None:
        self.nodes += 1
        if self.nodes > _MAX_YAML_NODES:
            raise AssessmentInputError("YAML-спецификация слишком сложна для разбора.")


def _parse_yaml_scalar_or_flow(raw: str, budget: _YamlBudget, *, depth: int = 0) -> Any:
    if depth > _MAX_YAML_DEPTH:
        raise AssessmentInputError("Превышена максимальная глубина вложенности YAML.")
    budget.step()
    text = raw.strip()
    if not text:
        return None
    if text.startswith("&"):
        parts = text.split(None, 1)
        anchor_name = parts[0][1:]
        rest = parts[1] if len(parts) > 1 else ""
        val = _parse_yaml_scalar_or_flow(rest, budget, depth=depth + 1) if rest else None
        if anchor_name and len(budget.anchors) < _MAX_YAML_ANCHORS:
            budget.anchors[anchor_name] = val
        return val
    if text.startswith("*"):
        alias = text[1:].strip()
        if alias in budget.anchors:
            return budget.anchors[alias]
        raise AssessmentInputError("Неразрешимая YAML-ссылка (*alias).")
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [
            _parse_yaml_scalar_or_flow(item, budget, depth=depth + 1)
            for item in _split_flow_items(inner)
        ]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            kv = _split_yaml_kv(item)
            if kv is None:
                raise AssessmentInputError("Некорректный flow-объект YAML.")
            k_raw, v_raw = kv
            k_str, _ = _unquote_yaml_scalar(k_raw)
            out[str(k_str)] = _parse_yaml_scalar_or_flow(v_raw, budget, depth=depth + 1)
        return out
    unquoted, quoted = _unquote_yaml_scalar(text)
    if quoted:
        return unquoted
    lower = unquoted.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    if re.fullmatch(r"[+-]?\d+", unquoted):
        try:
            return int(unquoted)
        except ValueError:
            return unquoted
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?", unquoted):
        try:
            return float(unquoted)
        except ValueError:
            return unquoted
    return unquoted


_BLOCK_SCALAR_TAGS = frozenset({"|", ">", "|-", "|+", ">-", ">+"})
_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?$")


def _parse_block_scalar_indicator(val_raw: str) -> tuple[bool, int | None, str] | None:
    """Parse a YAML 1.2 block scalar indicator into (folded, indent_offset, chomp), or None."""
    if not _BLOCK_SCALAR_RE.fullmatch(val_raw):
        return None
    folded = val_raw.startswith(">")
    explicit_indent: int | None = None
    chomp = "clip"
    for ch in val_raw[1:]:
        if ch.isdigit():
            explicit_indent = int(ch)
        elif ch == "-":
            chomp = "strip"
        elif ch == "+":
            chomp = "keep"
    return folded, explicit_indent, chomp


def _starts_block_scalar(clean: str) -> bool:
    check = clean
    if check == "-" or check.startswith("- "):
        rest = check[1:].strip()
        if _parse_block_scalar_indicator(rest) is not None:
            return True
        if rest.startswith("&"):
            parts = rest.split(None, 1)
            if len(parts) > 1 and _parse_block_scalar_indicator(parts[1].strip()) is not None:
                return True
        check = rest
    kv = _split_yaml_kv(check)
    if kv is None:
        return False
    val_raw = kv[1].strip()
    if val_raw.startswith("&"):
        parts = val_raw.split(None, 1)
        val_raw = parts[1].strip() if len(parts) > 1 else ""
    return _parse_block_scalar_indicator(val_raw) is not None


def _tokenize_yaml_lines(text: str) -> list[tuple[int, str, str]]:
    """Return list of (indent, clean_text, raw_content_after_indent), preserving block scalars."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    tokens: list[tuple[int, str, str]] = []
    block_parent_indent: int | None = None
    pending_blanks = 0
    for raw_line in normalized.split("\n"):
        if not raw_line.strip():
            if block_parent_indent is not None:
                pending_blanks += 1
            continue
        stripped_leading = raw_line.lstrip(" ")
        if stripped_leading.startswith("\t"):
            raise AssessmentInputError("YAML не должен использовать табуляцию в отступах.")
        indent = len(raw_line) - len(stripped_leading)
        if block_parent_indent is not None:
            if indent > block_parent_indent:
                for _ in range(pending_blanks):
                    tokens.append((block_parent_indent + 1, "", ""))
                pending_blanks = 0
                raw_content = raw_line[indent:]
                tokens.append((indent, raw_content, raw_content))
                continue
            block_parent_indent = None
            pending_blanks = 0
        clean = _strip_yaml_comment(stripped_leading)
        if not clean or clean in ("---", "..."):
            continue
        tokens.append((indent, clean, raw_line[indent:]))
        if _starts_block_scalar(clean):
            block_parent_indent = indent
            pending_blanks = 0
    return tokens


def _fold_block_scalar_lines(lines: list[str], *, chomp: str) -> str:
    """Fold YAML `>` block scalar lines while preserving blank-line paragraph breaks and indented blocks."""
    out_parts: list[str] = []
    blank_run = 0
    prev_indented = False
    for part in lines:
        if part == "":
            if out_parts:
                blank_run += 1
            else:
                out_parts.append("\n")
            continue
        is_indented = part.startswith((" ", "\t"))
        if not out_parts or out_parts[-1] == "\n":
            out_parts.append(part)
        elif blank_run > 0:
            out_parts.append("\n" * blank_run + part)
        elif is_indented or prev_indented:
            out_parts.append("\n" + part)
        else:
            out_parts.append(" " + part)
        blank_run = 0
        prev_indented = is_indented
    if chomp == "keep" and blank_run > 0:
        out_parts.append("\n" * blank_run)
    joined = "".join(out_parts)
    if chomp != "strip" and joined:
        joined += "\n"
    return joined


def _consume_block_scalar(
    tokens: list[tuple[int, str, str]], idx: int, parent_indent: int, indicator: str
) -> tuple[str, int]:
    """Consume a YAML literal (`|`) or folded (`>`) block scalar honoring indent/chomp modifiers."""
    parsed = _parse_block_scalar_indicator(indicator)
    if parsed is None:
        raise AssessmentInputError("Некорректный индикатор блочного скаляра в YAML-спецификации.")
    folded, explicit_indent, chomp = parsed
    lines: list[str] = []
    base_indent: int | None = (
        parent_indent + explicit_indent if explicit_indent is not None else None
    )
    while idx < len(tokens):
        t_indent, _, raw_content = tokens[idx]
        if t_indent <= parent_indent:
            break
        if not raw_content:
            lines.append("")
            idx += 1
            continue
        if base_indent is None:
            base_indent = t_indent
        elif explicit_indent is not None and t_indent < base_indent:
            raise AssessmentInputError("Некорректный отступ внутри блочного скаляра YAML.")
        extra = " " * max(0, t_indent - base_indent)
        lines.append(extra + raw_content.rstrip())
        idx += 1
    if chomp != "keep":
        while lines and lines[-1] == "":
            lines.pop()
    if folded:
        return _fold_block_scalar_lines(lines, chomp=chomp), idx
    joined = "\n".join(lines)
    if chomp != "strip" and joined:
        joined += "\n"
    return joined, idx


def _parse_yaml_block(
    tokens: list[tuple[int, str, str]],
    idx: int,
    expected_indent: int,
    budget: _YamlBudget,
    *,
    depth: int = 0,
) -> tuple[Any, int]:
    if depth > _MAX_YAML_DEPTH:
        raise AssessmentInputError("Превышена максимальная глубина вложенности YAML.")
    if idx >= len(tokens):
        return None, idx
    indent, clean, _ = tokens[idx]
    if clean == "-" or clean.startswith("- "):
        return _parse_yaml_seq(tokens, idx, indent, budget, depth=depth)
    return _parse_yaml_map(tokens, idx, indent, budget, depth=depth)


def _merge_yaml_mapping(target: dict[str, Any], merge_val: Any) -> None:
    if isinstance(merge_val, dict):
        for mk, mv in merge_val.items():
            target.setdefault(str(mk), mv)
    elif isinstance(merge_val, list):
        for item in merge_val:
            if isinstance(item, dict):
                for mk, mv in item.items():
                    target.setdefault(str(mk), mv)


def _parse_yaml_seq(
    tokens: list[tuple[int, str, str]],
    idx: int,
    seq_indent: int,
    budget: _YamlBudget,
    *,
    depth: int,
) -> tuple[list[Any], int]:
    result: list[Any] = []
    while idx < len(tokens):
        indent, clean, raw_content = tokens[idx]
        if indent < seq_indent:
            break
        if indent != seq_indent or not (clean == "-" or clean.startswith("- ")):
            break
        budget.step()
        after_dash = raw_content[1:]
        key_col = seq_indent + 1 + (len(after_dash) - len(after_dash.lstrip(" ")))
        rest = clean[1:].strip()
        idx += 1
        if not rest:
            if idx < len(tokens) and tokens[idx][0] > seq_indent:
                child, idx = _parse_yaml_block(
                    tokens, idx, tokens[idx][0], budget, depth=depth + 1
                )
            else:
                child = None
            result.append(child)
            continue
        if _parse_block_scalar_indicator(rest) is not None:
            val, idx = _consume_block_scalar(tokens, idx, seq_indent, rest)
            result.append(val)
            continue
        if rest == "-" or rest.startswith("- "):
            # Nested inline sequence item "- - x"
            sub_tokens = [(key_col, rest, rest)]
            sub_val, _ = _parse_yaml_seq(
                sub_tokens, 0, key_col, budget, depth=depth + 1
            )
            result.append(sub_val)
            continue
        kv = _split_yaml_kv(rest)
        if kv is not None:
            key_raw, val_raw = kv
            key_str, _ = _unquote_yaml_scalar(key_raw)
            anchor_name = ""
            if val_raw.startswith("&"):
                parts = val_raw.split(None, 1)
                anchor_name = parts[0][1:]
                val_raw = parts[1].strip() if len(parts) > 1 else ""
            if _parse_block_scalar_indicator(val_raw) is not None:
                val, idx = _consume_block_scalar(tokens, idx, seq_indent, val_raw)
            elif val_raw:
                val = _parse_yaml_scalar_or_flow(val_raw, budget, depth=depth + 1)
            elif idx < len(tokens) and tokens[idx][0] > seq_indent:
                # Look ahead: is next line a nested child of this key, or sibling key of this list item?
                nxt_indent, nxt_clean, _ = tokens[idx]
                if nxt_clean == "-" or nxt_clean.startswith("- ") or nxt_indent > key_col:
                    val, idx = _parse_yaml_block(
                        tokens, idx, nxt_indent, budget, depth=depth + 1
                    )
                else:
                    val = None
            else:
                val = None
            if anchor_name and len(budget.anchors) < _MAX_YAML_ANCHORS:
                budget.anchors[anchor_name] = val
            if str(key_str) == "<<":
                seed: dict[str, Any] | None = None
                deferred_seed: list[Any] | None = [val]
            else:
                seed = {str(key_str): val}
                deferred_seed = None
            if idx < len(tokens) and tokens[idx][0] >= key_col:
                item_map, idx = _parse_yaml_map(
                    tokens,
                    idx,
                    tokens[idx][0],
                    budget,
                    depth=depth + 1,
                    seed=seed,
                    deferred_seed=deferred_seed,
                )
            else:
                item_map = dict(seed or {})
                for merge_val in deferred_seed or ():
                    _merge_yaml_mapping(item_map, merge_val)
            result.append(item_map)
            continue
        result.append(_parse_yaml_scalar_or_flow(rest, budget, depth=depth + 1))
    return result, idx


def _parse_yaml_map(
    tokens: list[tuple[int, str, str]],
    idx: int,
    map_indent: int,
    budget: _YamlBudget,
    *,
    depth: int,
    seed: dict[str, Any] | None = None,
    deferred_seed: list[Any] | None = None,
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = dict(seed or {})
    deferred_merges: list[Any] = list(deferred_seed or ())
    while idx < len(tokens):
        indent, clean, _ = tokens[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            raise AssessmentInputError("Неожиданный отступ в YAML-спецификации.")
        if clean == "-" or clean.startswith("- "):
            break
        kv = _split_yaml_kv(clean)
        if kv is None:
            raise AssessmentInputError("Ожидалась пара ключ: значение в YAML-спецификации.")
        budget.step()
        key_raw, val_raw = kv
        key_str, _ = _unquote_yaml_scalar(key_raw)
        idx += 1
        anchor_name = ""
        if val_raw.startswith("&"):
            parts = val_raw.split(None, 1)
            anchor_name = parts[0][1:]
            val_raw = parts[1].strip() if len(parts) > 1 else ""
        if _parse_block_scalar_indicator(val_raw) is not None:
            val, idx = _consume_block_scalar(tokens, idx, map_indent, val_raw)
        elif val_raw:
            val = _parse_yaml_scalar_or_flow(val_raw, budget, depth=depth + 1)
        else:
            if idx < len(tokens) and (
                tokens[idx][0] > map_indent
                or (
                    tokens[idx][0] == map_indent
                    and (tokens[idx][1] == "-" or tokens[idx][1].startswith("- "))
                )
            ):
                val, idx = _parse_yaml_block(
                    tokens, idx, tokens[idx][0], budget, depth=depth + 1
                )
            else:
                val = None
        if anchor_name and len(budget.anchors) < _MAX_YAML_ANCHORS:
            budget.anchors[anchor_name] = val
        if str(key_str) == "<<":
            deferred_merges.append(val)
        else:
            result[str(key_str)] = val
    for merge_val in deferred_merges:
        _merge_yaml_mapping(result, merge_val)
    return result, idx


def _parse_yaml_subset(text: str) -> Any:
    """Pure-stdlib bounded YAML-subset parser suitable for OpenAPI/Swagger specs."""
    tokens = _tokenize_yaml_lines(text)
    if not tokens:
        raise AssessmentInputError("Спецификация OpenAPI пуста.")
    budget = _YamlBudget()
    value, next_idx = _parse_yaml_block(tokens, 0, tokens[0][0], budget, depth=0)
    if next_idx != len(tokens):
        raise AssessmentInputError("Не удалось полностью разобрать YAML-спецификацию.")
    return value


def _strip_quoted_segments(line: str) -> str:
    out: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    for ch in line:
        if in_dq:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
                out.append(" ")
            elif ch == "'":
                in_sq = True
                out.append(" ")
            elif ch == "#":
                break
            else:
                out.append(ch)
    return "".join(out)


def _check_yaml_safety(text: str) -> None:
    """Guard against YAML alias bombs or huge documents before parsing."""
    if text.count("\n") > 20000:
        raise AssessmentInputError("OpenAPI-спецификация содержит слишком много строк.")
    anchors = 0
    aliases = 0
    block_indent: int | None = None
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not raw_line.strip():
            continue
        stripped = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped)
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        clean = _strip_yaml_comment(stripped)
        if _starts_block_scalar(clean):
            block_indent = indent
        scan = _strip_quoted_segments(clean)
        anchors += len(re.findall(r"(?:^|(?<=[\s:\[,{]))&[A-Za-z0-9_-]+(?=$|[\s,\]}#])", scan))
        aliases += len(re.findall(r"(?:^|(?<=[\s:\[,{]))\*[A-Za-z0-9_-]+(?=$|[\s,\]}#])", scan))
    if anchors > _MAX_YAML_ANCHORS or aliases > _MAX_YAML_ALIASES:
        raise AssessmentInputError("Слишком много YAML-якорей или ссылок в спецификации.")


def _count_nodes_bounded(obj: Any, *, limit: int = _MAX_YAML_NODES, depth: int = 0) -> int:
    if depth > _MAX_YAML_DEPTH:
        raise AssessmentInputError("Превышена максимальная глубина вложенности спецификации.")
    count = 1
    if isinstance(obj, dict):
        for v in obj.values():
            count += _count_nodes_bounded(v, limit=limit - count, depth=depth + 1)
            if count > limit:
                raise AssessmentInputError("Спецификация превышает лимит сложности.")
    elif isinstance(obj, list):
        for item in obj:
            count += _count_nodes_bounded(item, limit=limit - count, depth=depth + 1)
            if count > limit:
                raise AssessmentInputError("Спецификация превышает лимит сложности.")
    return count


def _load_spec_document(spec_text: str) -> dict[str, Any]:
    if not isinstance(spec_text, str) or not spec_text.strip():
        raise AssessmentInputError("Укажите текст OpenAPI/Swagger спецификации в формате JSON или YAML.")
    raw_bytes = spec_text.encode("utf-8")
    if len(raw_bytes) > MAX_OPENAPI_BYTES:
        raise AssessmentInputError("OpenAPI-спецификация превышает лимит 512 КиБ.")
    stripped = spec_text.lstrip("\ufeff \t\r\n")
    doc: Any = None
    if stripped.startswith(("{", "[")):
        try:
            doc = json.loads(spec_text.lstrip("\ufeff"))
        except ValueError:
            doc = None
    if doc is None:
        _check_yaml_safety(spec_text)
        if _pyyaml is not None:
            try:
                doc = _pyyaml.safe_load(spec_text)
            except Exception:
                # Fall back to subset parser only to produce a clean error if malformed
                doc = _parse_yaml_subset(spec_text)
        else:
            doc = _parse_yaml_subset(spec_text)
    _count_nodes_bounded(doc)
    if not isinstance(doc, dict):
        raise AssessmentInputError("Корневой элемент OpenAPI-спецификации должен быть объектом.")
    return doc


def _resolve_pointer(doc: dict[str, Any], ref: str) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    cur: Any = doc
    for raw_part in ref[2:].split("/"):
        part = unquote(raw_part).replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _resolve_ref(
    doc: dict[str, Any],
    obj: Any,
    *,
    seen: frozenset[str] = frozenset(),
    depth: int = 0,
) -> Any:
    if depth > 12 or not isinstance(obj, dict):
        return obj
    ref = obj.get("$ref")
    if not isinstance(ref, str) or ref in seen:
        return obj
    target = _resolve_pointer(doc, ref)
    if not isinstance(target, dict):
        return obj
    merged = _resolve_ref(doc, target, seen=seen | {ref}, depth=depth + 1)
    if isinstance(merged, dict) and len(obj) > 1:
        extra = {k: v for k, v in obj.items() if k != "$ref"}
        combined = {**merged, **extra}
        if isinstance(merged.get("properties"), dict) and isinstance(extra.get("properties"), dict):
            combined["properties"] = {**merged["properties"], **extra["properties"]}
        if isinstance(merged.get("allOf"), list) and isinstance(extra.get("allOf"), list):
            combined["allOf"] = [*merged["allOf"], *extra["allOf"]]
        if isinstance(merged.get("parameters"), list) and isinstance(extra.get("parameters"), list):
            combined["parameters"] = [*merged["parameters"], *extra["parameters"]]
        if isinstance(merged.get("required"), list) and isinstance(extra.get("required"), list):
            combined["required"] = list(dict.fromkeys([*merged["required"], *extra["required"]]))
        return combined
    return merged


def _collect_unresolved_refs(doc: dict[str, Any], warnings: list[str]) -> None:
    """Walk the spec iteratively to warn on external or broken $ref pointers without network I/O."""
    stack: list[Any] = [doc]
    seen_ids: set[int] = set()
    visited_nodes = 0
    while stack and visited_nodes < _MAX_YAML_NODES:
        cur = stack.pop()
        obj_id = id(cur)
        if obj_id in seen_ids:
            continue
        seen_ids.add(obj_id)
        visited_nodes += 1
        if isinstance(cur, dict):
            raw_ref = cur.get("$ref")
            if isinstance(raw_ref, str) and raw_ref.strip():
                ref_str = " ".join(raw_ref.split())
                ref_preview = ref_str[:120]
                if not ref_str.startswith("#"):
                    warnings.append(
                        f"Внешняя ссылка $ref ({ref_preview}) не загружается из соображений безопасности."
                    )
                elif _resolve_pointer(doc, ref_str) is None:
                    warnings.append(
                        f"Внутренняя ссылка $ref ({ref_preview}) не найдена в спецификации."
                    )
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)


def _extract_response_schema_branches(
    doc: dict[str, Any],
    schema: Any,
    *,
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> list[set[str]]:
    """Extract discrete property-path sets when a response schema uses oneOf/anyOf variants."""
    if depth > 4 or not isinstance(schema, dict):
        return []
    ref = schema.get("$ref")
    resolved = _resolve_ref(doc, schema, seen=seen) if isinstance(ref, str) else schema
    next_seen = (seen | {ref}) if isinstance(ref, str) else seen
    if not isinstance(resolved, dict):
        return []
    branch_list: list[Any] = []
    for combo in ("oneOf", "anyOf"):
        raw_branches = resolved.get(combo)
        if isinstance(raw_branches, list) and raw_branches:
            branch_list.extend(raw_branches[:16])
    if not branch_list:
        return []
    base_schema = {k: v for k, v in resolved.items() if k not in ("oneOf", "anyOf")}
    base_paths, _ = _schema_field_paths(doc, base_schema, seen=next_seen) if base_schema else (set(), False)
    out: list[set[str]] = []
    for br in branch_list[:16]:
        if not isinstance(br, dict):
            continue
        sub_branches = _extract_response_schema_branches(doc, br, depth=depth + 1, seen=next_seen)
        if sub_branches:
            for sb in sub_branches:
                merged = base_paths | sb
                if merged and len(merged) <= _MAX_RESPONSE_FIELDS:
                    out.append(merged)
            continue
        b_paths, b_has = _schema_field_paths(doc, br, seen=next_seen)
        merged = base_paths | b_paths
        if b_has and merged and len(merged) <= _MAX_RESPONSE_FIELDS:
            out.append(merged)
    return out if len(out) >= 2 else []


def _primary_schema_type(schema: Any, fallback: Any = "string") -> str:
    """Normalize an OpenAPI 3.0/3.1 or Swagger 2.0 schema type (including 3.1 type arrays) to a single string."""
    raw_type = schema.get("type") if isinstance(schema, dict) else None
    if raw_type is None:
        raw_type = fallback
    if isinstance(raw_type, list):
        non_null = next(
            (str(t).strip() for t in raw_type if isinstance(t, str) and t.strip() and t.strip() != "null"),
            None,
        )
        if non_null:
            return non_null
        first_str = next((str(t).strip() for t in raw_type if isinstance(t, str) and t.strip()), "")
        return first_str or "string"
    if isinstance(raw_type, str) and raw_type.strip():
        return raw_type.strip()
    return "string"


def _schema_sample(
    doc: dict[str, Any],
    schema: Any,
    *,
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> Any:
    if depth > 8 or not isinstance(schema, dict):
        return {}
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return {}
        resolved = _resolve_ref(doc, schema, seen=seen)
        if isinstance(resolved, dict) and resolved is not schema:
            return _schema_sample(doc, resolved, depth=depth, seen=seen | {ref})
    if "const" in schema:
        return schema["const"]
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if isinstance(schema.get("examples"), list) and schema["examples"]:
        return schema["examples"][0]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    if isinstance(schema.get("allOf"), list):
        merged: dict[str, Any] = {}
        prim_sample: Any = None
        has_prim = False
        for branch in schema["allOf"][:6]:
            part = _schema_sample(doc, branch, depth=depth + 1, seen=seen)
            if isinstance(part, dict):
                merged.update(part)
            elif not has_prim and part is not None:
                prim_sample = part
                has_prim = True
        if merged:
            return merged
        if has_prim:
            return prim_sample
    for combo in ("oneOf", "anyOf"):
        if isinstance(schema.get(combo), list) and schema[combo]:
            for branch in schema[combo][:4]:
                resolved_b = _resolve_ref(doc, branch, seen=seen)
                if isinstance(resolved_b, dict) and _primary_schema_type(resolved_b, "") != "null":
                    return _schema_sample(doc, resolved_b, depth=depth + 1, seen=seen)
    stype = _primary_schema_type(schema, "")
    if stype == "object" or isinstance(schema.get("properties"), dict) or isinstance(schema.get("additionalProperties"), dict):
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            out: dict[str, Any] = {}
            for k, prop_schema in list(props.items())[:24]:
                if isinstance(k, str):
                    out[k] = _schema_sample(doc, prop_schema, depth=depth + 1, seen=seen)
            return out
        add_props = schema.get("additionalProperties")
        if isinstance(add_props, dict):
            return {"key": _schema_sample(doc, add_props, depth=depth + 1, seen=seen)}
        return {}
    if stype == "array" or "items" in schema or isinstance(schema.get("prefixItems"), list):
        prefix_items = schema.get("prefixItems")
        if isinstance(prefix_items, list) and prefix_items:
            return [
                _schema_sample(doc, item_s, depth=depth + 1, seen=seen)
                for item_s in prefix_items[:8]
                if isinstance(item_s, dict)
            ]
        items = schema.get("items")
        return [_schema_sample(doc, items, depth=depth + 1, seen=seen)] if isinstance(items, dict) else []
    if stype == "integer":
        return 1
    if stype == "number":
        return 1.0
    if stype == "boolean":
        return False
    fmt = str(schema.get("format") or "").lower()
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "email":
        return "user@example.com"
    if fmt in ("uri", "url"):
        return "https://example.com"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    return "example"


def _schema_field_paths(
    doc: dict[str, Any],
    schema: Any,
    *,
    prefix: str = "",
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> tuple[set[str], bool]:
    """Return (field_paths, has_defined_properties) from an OpenAPI schema."""
    if depth > 6 or not isinstance(schema, dict):
        return set(), False
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return set(), False
        resolved = _resolve_ref(doc, schema, seen=seen)
        if isinstance(resolved, dict) and resolved is not schema:
            return _schema_field_paths(doc, resolved, prefix=prefix, depth=depth, seen=seen | {ref})
    paths: set[str] = set()
    has_props = False
    for combo in ("allOf", "oneOf", "anyOf"):
        branches = schema.get(combo)
        if isinstance(branches, list):
            for branch in branches[:64]:
                b_paths, b_has = _schema_field_paths(
                    doc, branch, prefix=prefix, depth=depth + 1, seen=seen
                )
                paths.update(b_paths)
                has_props = has_props or b_has
    props = schema.get("properties")
    if isinstance(props, dict) and props:
        has_props = True
        for key, child in props.items():
            if not isinstance(key, str):
                continue
            path = f"{prefix}.{key}" if prefix else key
            paths.add(path)
            c_paths, _ = _schema_field_paths(
                doc, child, prefix=path, depth=depth + 1, seen=seen
            )
            paths.update(c_paths)
    items = schema.get("items")
    if isinstance(items, dict):
        i_paths, i_has = _schema_field_paths(
            doc, items, prefix=prefix, depth=depth + 1, seen=seen
        )
        paths.update(i_paths)
        has_props = has_props or i_has
    prefix_items = schema.get("prefixItems")
    if isinstance(prefix_items, list):
        for item in prefix_items[:8]:
            if isinstance(item, dict):
                pi_paths, pi_has = _schema_field_paths(
                    doc, item, prefix=prefix, depth=depth + 1, seen=seen
                )
                paths.update(pi_paths)
                has_props = has_props or pi_has
    return paths, has_props


def _safe_server_url(raw_url: str, base_url: str) -> str:
    val = str(raw_url or "").strip()
    if not val:
        return ""
    if val.startswith(("http://", "https://")):
        joined = val
    elif base_url:
        # Preserve explicit root-relative server paths cleanly instead of appending to base_url's path.
        if val.startswith("/"):
            bp = urlsplit(base_url)
            joined = urlunsplit((bp.scheme, bp.netloc, val, "", ""))
        else:
            joined = urljoin(base_url, val)
    else:
        return val
    try:
        sp = urlsplit(joined)
    except ValueError:
        return ""
    if sp.scheme not in ("http", "https") or not sp.hostname:
        return ""
    host = f"[{sp.hostname}]" if ":" in sp.hostname else sp.hostname
    netloc = host + (f":{sp.port}" if sp.port else "")
    return urlunsplit((sp.scheme, netloc, sp.path or "", "", ""))


def _expand_server_template(server_obj: dict[str, Any]) -> str:
    raw_url = str(server_obj.get("url") or "").strip()
    variables = server_obj.get("variables")
    if isinstance(variables, dict) and "{" in raw_url:
        for var_name, meta in variables.items():
            if isinstance(var_name, str) and isinstance(meta, dict):
                default_val = meta.get("default")
                if isinstance(default_val, (str, int, float)):
                    raw_url = raw_url.replace(f"{{{var_name}}}", str(default_val))
    return raw_url


def _join_url_path(server_url: str, path: str) -> str:
    clean_path = path if path.startswith("/") else f"/{path}"
    if not server_url:
        return clean_path
    if server_url.startswith(("http://", "https://")):
        sp = urlsplit(server_url)
        base_path = sp.path.rstrip("/")
        if base_path and clean_path.startswith(base_path + "/"):
            full_path = clean_path
        elif base_path and clean_path == base_path:
            full_path = clean_path
        else:
            full_path = (base_path + clean_path) if base_path else clean_path
        return urlunsplit((sp.scheme, sp.netloc, full_path, "", ""))
    base_rel = server_url.rstrip("/")
    return f"{base_rel}{clean_path}" if base_rel and not clean_path.startswith(base_rel + "/") else clean_path


def _extract_version_prefixes(paths: list[str]) -> list[str]:
    found: set[str] = set()
    for p in paths:
        for match in _VERSION_SEGMENT_RE.finditer(str(p or "")):
            found.add("/" + match.group(1).lower())
    return sorted(found)


def _has_required_security(sec_obj: Any) -> bool:
    """Return True iff security list is non-empty and requires at least one non-empty scheme."""
    if not isinstance(sec_obj, list) or not sec_obj:
        return False
    return all(isinstance(req, dict) and len(req) > 0 for req in sec_obj)


def _format_sample_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val)


def _extract_servers_list(raw_servers: Any, base_url: str, warnings: list[str]) -> list[str]:
    out: list[str] = []
    if not isinstance(raw_servers, list):
        return out
    for entry in raw_servers[:10]:
        if isinstance(entry, dict):
            expanded = _expand_server_template(entry)
            if "{" in expanded or "}" in expanded:
                warnings.append("URL сервера OpenAPI содержит незаполненные шаблонные переменные.")
            safe = _safe_server_url(expanded, base_url)
            if safe and safe not in out:
                out.append(safe)
    return out


def _extract_security_schemes(doc: dict[str, Any], fmt: str) -> list[dict[str, str]]:
    if fmt == "openapi3":
        raw_schemes = (
            doc.get("components", {}).get("securitySchemes")
            if isinstance(doc.get("components"), dict)
            else None
        )
    else:
        raw_schemes = doc.get("securityDefinitions")
    if not isinstance(raw_schemes, dict):
        return []
    schemes_out: list[dict[str, str]] = []
    for raw_name, raw_def in list(raw_schemes.items())[:16]:
        if not isinstance(raw_name, str):
            continue
        resolved = _resolve_ref(doc, raw_def)
        if not isinstance(resolved, dict):
            continue
        entry: dict[str, str] = {
            "name": raw_name[:64],
            "type": str(resolved.get("type") or "")[:32],
        }
        if resolved.get("scheme"):
            entry["scheme"] = str(resolved["scheme"])[:32]
        if resolved.get("in"):
            entry["in"] = str(resolved["in"])[:16]
        if resolved.get("name"):
            entry["param_name"] = str(resolved["name"])[:64]
        schemes_out.append(entry)
    return schemes_out


def parse_openapi_spec(spec_text: str, *, base_url: str = "") -> dict[str, Any]:
    """Parse OpenAPI 3.x or Swagger 2.0 JSON/YAML safely without external dependencies."""
    if base_url:
        _url(base_url)
    doc = _load_spec_document(spec_text)

    openapi_ver = doc.get("openapi")
    swagger_ver = doc.get("swagger")
    paths_obj = doc.get("paths")
    if openapi_ver is None and swagger_ver is None and not isinstance(paths_obj, dict):
        raise AssessmentInputError(
            "Спецификация не распознана как OpenAPI/Swagger (отсутствуют openapi/swagger и paths)."
        )
    if paths_obj is None:
        paths_obj = {}
    if not isinstance(paths_obj, dict):
        raise AssessmentInputError("Раздел paths спецификации должен быть объектом.")

    fmt = "swagger2" if swagger_ver is not None and openapi_ver is None else "openapi3"
    spec_version = str(openapi_ver if openapi_ver is not None else swagger_ver or "unknown")[:32]
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("title") or "")[:160]
    api_version = str(info.get("version") or "")[:64]

    servers: list[str] = []
    warnings: list[str] = []
    if fmt == "openapi3":
        servers = _extract_servers_list(doc.get("servers"), base_url, warnings)
    else:
        host = str(doc.get("host") or "").strip()
        base_path = str(doc.get("basePath") or "").strip()
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else []
        scheme = next((str(s).lower() for s in schemes if str(s).lower() in ("https", "http")), "")
        if not scheme and base_url:
            scheme = urlsplit(base_url).scheme
        if host:
            safe = _safe_server_url(f"{scheme or 'https'}://{host}{base_path}", base_url)
            if safe:
                servers.append(safe)
        elif base_path:
            safe = _safe_server_url(base_path, base_url)
            if safe:
                servers.append(safe)

    if not servers and base_url:
        bp = urlsplit(base_url)
        servers.append(urlunsplit((bp.scheme, bp.netloc, "", "", "")))

    for srv in servers:
        if srv.startswith("http://"):
            sp = urlsplit(srv)
            if (sp.hostname or "").lower() not in ("localhost", "127.0.0.1", "::1"):
                warnings.append(f"Сервер {srv} использует незашифрованный HTTP.")

    primary_server = servers[0] if servers else ""
    security_schemes = _extract_security_schemes(doc, fmt)
    global_security = doc.get("security")
    global_has_security = _has_required_security(global_security)
    all_servers: list[str] = list(servers)
    _collect_unresolved_refs(doc, warnings)

    endpoints: list[dict[str, Any]] = []

    def _consume_path_collection(items_map: dict[Any, Any], *, is_webhook: bool) -> None:
        for raw_key, raw_path_item in items_map.items():
            if len(endpoints) >= _MAX_ENDPOINTS:
                break
            if not isinstance(raw_key, str) or not isinstance(raw_path_item, dict):
                continue
            raw_path = (
                raw_key
                if (not is_webhook or raw_key.startswith("/"))
                else f"/webhooks/{raw_key}"
            )
            path_item = _resolve_ref(doc, raw_path_item)
            if not isinstance(path_item, dict):
                continue
            path_params_raw = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
            path_servers = (
                _extract_servers_list(path_item.get("servers"), base_url, warnings)
                if fmt == "openapi3" and isinstance(path_item.get("servers"), list)
                else servers
            )

            for method_lower in _HTTP_METHODS:
                raw_op = path_item.get(method_lower)
                if not isinstance(raw_op, dict):
                    continue
                op = _resolve_ref(doc, raw_op)
                if not isinstance(op, dict):
                    continue
                method = method_lower.upper()
                op_servers = (
                    _extract_servers_list(op.get("servers"), base_url, warnings)
                    if fmt == "openapi3" and isinstance(op.get("servers"), list)
                    else path_servers
                )
                for srv in op_servers:
                    if srv not in all_servers:
                        all_servers.append(srv)
                op_primary_server = op_servers[0] if op_servers else primary_server

                merged_params: dict[tuple[str, str], dict[str, Any]] = {}
                op_params_raw = op.get("parameters") if isinstance(op.get("parameters"), list) else []
                for p_raw in [*path_params_raw, *op_params_raw]:
                    p_obj = _resolve_ref(doc, p_raw)
                    if not isinstance(p_obj, dict):
                        continue
                    pname = p_obj.get("name")
                    pin = p_obj.get("in")
                    if not isinstance(pname, str) or not isinstance(pin, str):
                        continue
                    merged_params[(pname, pin)] = p_obj

                params_out: list[dict[str, Any]] = []
                query_params: list[str] = []
                sample_query: dict[str, str] = {}
                body_param_schema = None
                form_sample_parts: dict[str, str] = {}
                for (pname, pin), p_obj in merged_params.items():
                    if pin == "body" and fmt == "swagger2":
                        body_param_schema = p_obj.get("schema")
                        continue
                    raw_pschema = p_obj.get("schema")
                    if raw_pschema is None and isinstance(p_obj.get("content"), dict):
                        first_media = next(
                            (m for m in p_obj["content"].values() if isinstance(m, dict)),
                            None,
                        )
                        if isinstance(first_media, dict):
                            raw_pschema = first_media.get("schema")
                    pschema = _resolve_ref(doc, raw_pschema) if isinstance(raw_pschema, dict) else {}
                    ptype = _primary_schema_type(pschema, p_obj.get("type") or "string")
                    params_out.append(
                        {
                            "name": pname,
                            "in": pin,
                            "required": bool(p_obj.get("required", False)),
                            "type": ptype,
                        }
                    )
                    if pin == "query":
                        query_params.append(pname)
                        s_val = _schema_sample(doc, pschema) if isinstance(pschema, dict) and pschema else "test"
                        sample_query[pname] = _format_sample_scalar(s_val)
                    elif pin == "formData" and fmt == "swagger2":
                        form_sample_parts[pname] = "test"

                request_content_type = ""
                sample_body = ""
                request_fields: list[str] = []
                if fmt == "openapi3":
                    req_body = _resolve_ref(doc, op.get("requestBody"))
                    if isinstance(req_body, dict) and isinstance(req_body.get("content"), dict):
                        content_map = req_body["content"]
                        chosen_ct = (
                            "application/json"
                            if "application/json" in content_map
                            else next((ct for ct in content_map if isinstance(ct, str) and "json" in ct.lower()), "")
                        )
                        if not chosen_ct:
                            chosen_ct = next((ct for ct in content_map if isinstance(ct, str)), "")
                        media = content_map.get(chosen_ct) if chosen_ct else None
                        if isinstance(media, dict):
                            request_content_type = chosen_ct
                            r_schema = _resolve_ref(doc, media.get("schema"))
                            media_examples = media.get("examples")
                            if "example" in media:
                                sample_obj = media["example"]
                            elif isinstance(media_examples, dict) and media_examples:
                                resolved_ex = next(
                                    (
                                        (_resolve_ref(doc, ex_item).get("value")
                                         if isinstance(_resolve_ref(doc, ex_item), dict)
                                         and "value" in _resolve_ref(doc, ex_item)
                                         else ex_item)
                                        for ex_item in media_examples.values()
                                    ),
                                    None,
                                )
                                sample_obj = (
                                    resolved_ex
                                    if resolved_ex is not None
                                    else (_schema_sample(doc, r_schema) if isinstance(r_schema, dict) else {})
                                )
                            elif isinstance(r_schema, dict):
                                sample_obj = _schema_sample(doc, r_schema)
                            else:
                                sample_obj = {}
                            if isinstance(r_schema, dict):
                                req_paths, _ = _schema_field_paths(doc, r_schema)
                                request_fields = sorted(req_paths)[:30]
                            elif isinstance(sample_obj, dict):
                                request_fields = sorted(
                                    str(k) for k in sample_obj.keys() if isinstance(k, str)
                                )[:30]
                            if "json" in chosen_ct.lower() and isinstance(sample_obj, (dict, list)):
                                sample_body = json.dumps(sample_obj, ensure_ascii=False)
                            elif "x-www-form-urlencoded" in chosen_ct.lower() and isinstance(sample_obj, dict):
                                sample_body = urlencode(
                                    [(str(k), _format_sample_scalar(v)) for k, v in sample_obj.items()]
                                )
                else:
                    consumes = op.get("consumes") if isinstance(op.get("consumes"), list) else doc.get("consumes")
                    if isinstance(body_param_schema, dict):
                        request_content_type = "application/json"
                        sample_obj = _schema_sample(doc, body_param_schema)
                        req_paths, _ = _schema_field_paths(doc, body_param_schema)
                        request_fields = sorted(req_paths)[:30]
                        if isinstance(sample_obj, (dict, list)):
                            sample_body = json.dumps(sample_obj, ensure_ascii=False)
                    elif form_sample_parts:
                        request_content_type = "application/x-www-form-urlencoded"
                        sample_body = urlencode(
                            [(str(k), _format_sample_scalar(v)) for k, v in form_sample_parts.items()]
                        )
                        request_fields = sorted(form_sample_parts.keys())[:30]
                    elif isinstance(consumes, list) and consumes:
                        request_content_type = str(consumes[0])

                two_xx_fields: set[str] = set()
                default_fields: set[str] = set()
                has_two_xx_schema = False
                has_default_schema = False
                response_fields_by_status: dict[str, list[str]] = {}
                response_branches_by_status: dict[str, list[list[str]]] = {}
                response_fields_truncated_by_status: dict[str, bool] = {}
                responses_obj = op.get("responses")
                if isinstance(responses_obj, dict):
                    norm_responses = {str(k): v for k, v in responses_obj.items()}
                    ordered_codes: list[str] = []
                    for preferred in ("200", "201", "202", "203", "206"):
                        if preferred in norm_responses:
                            ordered_codes.append(preferred)
                    for raw_code in sorted(norm_responses):
                        if (
                            raw_code not in ordered_codes
                            and raw_code.isdigit()
                            and 200 <= int(raw_code) < 300
                        ):
                            ordered_codes.append(raw_code)
                    if "default" in norm_responses:
                        ordered_codes.append("default")

                    for code in ordered_codes:
                        raw_resp = norm_responses.get(code)
                        resp_obj = _resolve_ref(doc, raw_resp)
                        if not isinstance(resp_obj, dict):
                            continue
                        resp_schema = None
                        if fmt == "openapi3" and isinstance(resp_obj.get("content"), dict):
                            c_map = resp_obj["content"]
                            ct_key = "application/json" if "application/json" in c_map else next(
                                (ct for ct in c_map if isinstance(ct, str) and "json" in ct.lower()), ""
                            )
                            if ct_key and isinstance(c_map.get(ct_key), dict):
                                resp_schema = c_map[ct_key].get("schema")
                        elif fmt == "swagger2":
                            resp_schema = resp_obj.get("schema")
                        if isinstance(resp_schema, dict):
                            fields, has_props = _schema_field_paths(doc, resp_schema)
                            branches = _extract_response_schema_branches(doc, resp_schema)
                            if branches:
                                response_branches_by_status[code] = [sorted(b) for b in branches]
                            if has_props:
                                sorted_code_fields = sorted(fields)
                                code_trunc = len(sorted_code_fields) > _MAX_RESPONSE_FIELDS
                                response_fields_by_status[code] = sorted_code_fields[
                                    :_MAX_RESPONSE_FIELDS
                                ]
                                if code_trunc:
                                    response_fields_truncated_by_status[code] = True
                                if code == "default":
                                    has_default_schema = True
                                    default_fields.update(fields)
                                else:
                                    has_two_xx_schema = True
                                    two_xx_fields.update(fields)

                has_response_schema = has_two_xx_schema or has_default_schema
                combined_response_fields = (
                    two_xx_fields if has_two_xx_schema else default_fields
                )
                sorted_response_fields = (
                    sorted(combined_response_fields) if has_response_schema else []
                )
                response_fields_truncated = (
                    len(sorted_response_fields) > _MAX_RESPONSE_FIELDS
                    or (
                        any(
                            response_fields_truncated_by_status.get(c)
                            for c in response_fields_by_status
                            if c != "default"
                        )
                        if has_two_xx_schema
                        else bool(response_fields_truncated_by_status.get("default"))
                    )
                )

                if "security" in op:
                    requires_auth = _has_required_security(op.get("security"))
                else:
                    requires_auth = global_has_security

                deprecated = bool(op.get("deprecated", False))
                if not is_webhook and method in _MUTATING_HTTP_METHODS and not requires_auth:
                    warnings.append(f"Изменяющая операция {method} {raw_path} описана без схемы security.")
                if deprecated:
                    warnings.append(f"Эндпоинт {method} {raw_path} отмечен как deprecated.")

                full_url = _join_url_path(op_primary_server, raw_path)
                ep_entry: dict[str, Any] = {
                    "path": raw_path,
                    "method": method,
                    "url": full_url,
                    "operation_id": str(op.get("operationId") or "")[:128],
                    "summary": str(op.get("summary") or op.get("description") or "").strip().splitlines()[0][:160]
                    if str(op.get("summary") or op.get("description") or "").strip()
                    else "",
                    "requires_auth": requires_auth,
                    "deprecated": deprecated,
                    "tags": [str(t)[:48] for t in (op.get("tags") or []) if isinstance(t, str)][:8],
                    "parameters": params_out[:32],
                    "query_params": query_params[:20],
                    "sample_query": sample_query,
                    "request_content_type": request_content_type,
                    "sample_body": sample_body,
                    "request_fields": request_fields,
                    "response_fields": sorted_response_fields[:_MAX_RESPONSE_FIELDS],
                    "response_fields_truncated": response_fields_truncated,
                    "response_fields_by_status": response_fields_by_status,
                    "response_fields_truncated_by_status": response_fields_truncated_by_status,
                }
                if response_branches_by_status:
                    ep_entry["response_branches_by_status"] = response_branches_by_status
                if is_webhook:
                    ep_entry["webhook"] = True
                if op_servers != servers:
                    ep_entry["servers"] = op_servers
                endpoints.append(ep_entry)
                if len(endpoints) >= _MAX_ENDPOINTS:
                    warnings.append(f"Количество эндпоинтов ограничено {_MAX_ENDPOINTS}.")
                    return

    _consume_path_collection(paths_obj, is_webhook=False)
    webhooks_obj = doc.get("webhooks") if fmt == "openapi3" else None
    if isinstance(webhooks_obj, dict) and len(endpoints) < _MAX_ENDPOINTS:
        _consume_path_collection(webhooks_obj, is_webhook=True)

    version_prefixes = _extract_version_prefixes([*all_servers, *(ep["path"] for ep in endpoints)])
    if len(version_prefixes) > 1:
        warnings.append(f"В спецификации смешаны версии API: {', '.join(version_prefixes)}.")

    dedup_warnings: list[str] = []
    for w in warnings:
        if w not in dedup_warnings:
            dedup_warnings.append(w)

    spec_summary = {
        "format": fmt,
        "spec_version": spec_version,
        "title": title,
        "api_version": api_version,
        "path_count": len(paths_obj),
        "endpoint_count": len(endpoints),
        "server_urls": servers,
        "version_prefixes": version_prefixes,
    }
    if security_schemes:
        spec_summary["security_schemes"] = security_schemes
    parsed_out: dict[str, Any] = {
        "format": fmt,
        "spec_version": spec_version,
        "title": title,
        "api_version": api_version,
        "servers": servers,
        "methods": sorted({ep["method"] for ep in endpoints}),
        "endpoints": endpoints,
        "warnings": dedup_warnings[:30],
        "spec_summary": spec_summary,
    }
    if security_schemes:
        parsed_out["security_schemes"] = security_schemes
    return parsed_out


def _strip_server_prefix(path: str, servers: list[str]) -> list[str]:
    candidates = [path or "/"]
    for srv in servers:
        if srv.startswith(("http://", "https://")):
            srv_path = urlsplit(srv).path.rstrip("/")
        else:
            srv_path = srv.rstrip("/")
        if srv_path and srv_path != "/" and (path == srv_path or path.startswith(srv_path + "/")):
            trimmed = path[len(srv_path) :] or "/"
            if trimmed not in candidates:
                candidates.append(trimmed)
    return candidates


def _match_path_segment(t_seg: str, a_seg: str) -> int:
    """Return segment match score (2 exact, 1 partial template, 0 full-param, -1 mismatch)."""
    if t_seg == a_seg:
        return 2
    if t_seg.startswith("{") and t_seg.endswith("}") and "{" not in t_seg[1:-1] and a_seg:
        return 0
    if "{" in t_seg and "}" in t_seg and a_seg:
        parts = re.split(r"(\{[^{}]+\})", t_seg)
        if parts and len(parts) <= 9:
            pattern = "^" + "".join(
                "[^/]+" if (p.startswith("{") and p.endswith("}")) else re.escape(p)
                for p in parts
            ) + "$"
            if re.fullmatch(pattern, a_seg):
                return 1
    return -1


def _match_path_template(template: str, actual: str) -> tuple[bool, int]:
    """Return (matched, literal_segment_score); higher score prefers exact matches over {id}."""
    t_parts = [p for p in (template or "/").split("/") if p]
    a_parts = [p for p in (actual or "/").split("/") if p]
    if len(t_parts) != len(a_parts):
        return False, -1
    score = 0
    for t_seg, a_seg in zip(t_parts, a_parts):
        seg_score = _match_path_segment(t_seg, a_seg)
        if seg_score < 0:
            return False, -1
        score += seg_score
    return True, score


def match_openapi_operation(
    parsed_spec: dict[str, Any], target_url: str, method: str
) -> dict[str, Any]:
    """Match a live endpoint against parsed OpenAPI spec and detect version/inventory drift."""
    target_path = urlsplit(target_url).path or "/"
    servers = parsed_spec.get("servers") or []
    candidate_paths = _strip_server_prefix(target_path, servers)
    endpoints = parsed_spec.get("endpoints") or []

    best_op = None
    best_score = -1
    same_path_other_methods: list[str] = []
    for ep in endpoints:
        ep_path = ep.get("path", "/")
        ep_candidates = (
            _strip_server_prefix(target_path, ep["servers"])
            if ep.get("servers")
            else candidate_paths
        )
        for cand in ep_candidates:
            ok, score = _match_path_template(ep_path, cand)
            if ok:
                if ep.get("method") == method.upper():
                    if score > best_score:
                        best_score = score
                        best_op = ep
                else:
                    same_path_other_methods.append(ep.get("method", ""))

    drift_reasons: list[str] = []
    target_versions = _extract_version_prefixes([target_path])
    spec_versions = parsed_spec.get("spec_summary", {}).get("version_prefixes") or []
    if target_versions and spec_versions and not set(target_versions).issubset(set(spec_versions)):
        drift_reasons.append(
            f"версия пути {', '.join(target_versions)} не совпадает со спецификацией ({', '.join(spec_versions)})"
        )

    if best_op is None:
        if same_path_other_methods:
            drift_reasons.append(
                f"метод {method.upper()} не описан для пути (в спецификации: {', '.join(sorted(set(same_path_other_methods)))})"
            )
        else:
            # Check if stripped candidate path exists under a different version segment
            stripped_no_vers = {
                _VERSION_SEGMENT_RE.sub("", cand) or "/" for cand in candidate_paths
            }
            alt_versions: list[str] = []
            for ep in endpoints:
                ep_path = ep.get("path", "/")
                if _VERSION_SEGMENT_RE.sub("", ep_path) in stripped_no_vers and ep.get("method") == method.upper():
                    alt_versions.extend(_extract_version_prefixes([ep_path]))
            if alt_versions:
                drift_reasons.append(
                    f"путь {target_path} отличается версией от спецификации ({', '.join(sorted(set(alt_versions)))})"
                )
            else:
                drift_reasons.append(f"операция {method.upper()} {target_path} отсутствует в OpenAPI (shadow/undocumented API)")
    elif best_op.get("deprecated"):
        drift_reasons.append(f"операция {method.upper()} {best_op.get('path')} отмечена в OpenAPI как deprecated")

    return {
        "matched": best_op is not None,
        "operation": best_op,
        "drift_reasons": drift_reasons,
    }


def _collect_actual_paths(
    value: Any, *, prefix: str = "", depth: int = 0, out: set[str] | None = None
) -> set[str]:
    if out is None:
        out = set()
    if depth > 6:
        return out
    if isinstance(value, dict):
        for k, child in value.items():
            if not isinstance(k, str):
                continue
            path = f"{prefix}.{k}" if prefix else k
            out.add(path)
            _collect_actual_paths(child, prefix=path, depth=depth + 1, out=out)
    elif isinstance(value, list):
        for item in value[:25]:
            _collect_actual_paths(item, prefix=prefix, depth=depth + 1, out=out)
    return out


def _undocumented_fields_for_set(
    documented: set[str], actual_paths: set[str]
) -> list[str]:
    ancestor_prefixes: set[str] = set()
    for d in documented:
        parts = d.split(".")
        for i in range(1, len(parts)):
            ancestor_prefixes.add(".".join(parts[:i]))
    untyped_containers = documented - ancestor_prefixes
    undocumented: list[str] = []
    for path in sorted(actual_paths):
        if path in documented:
            continue
        parts = path.split(".")
        if any(".".join(parts[:i]) in untyped_containers for i in range(1, len(parts))):
            continue
        if path in ancestor_prefixes:
            continue
        undocumented.append(path)
    return undocumented


def compare_response_against_schema(
    operation: dict[str, Any] | None,
    response_json: Any,
    *,
    status_code: int | None = None,
) -> dict[str, Any]:
    """Compare live JSON response property paths against documented OpenAPI response_fields."""
    if not isinstance(operation, dict):
        return {"documented": False, "undocumented_fields": []}
    code_key = str(status_code) if status_code is not None else ""
    by_status = operation.get("response_fields_by_status") or {}
    branches_by_status = operation.get("response_branches_by_status") or {}
    trunc_by_status = operation.get("response_fields_truncated_by_status") or {}
    discrete_branches: list[set[str]] = []
    if code_key and (code_key in by_status or code_key in trunc_by_status):
        if trunc_by_status.get(code_key):
            return {"documented": False, "undocumented_fields": [], "truncated": True}
        raw_documented = by_status.get(code_key) or []
        discrete_branches = [set(b) for b in (branches_by_status.get(code_key) or []) if b]
    else:
        if operation.get("response_fields_truncated"):
            return {"documented": False, "undocumented_fields": [], "truncated": True}
        raw_documented = operation.get("response_fields") or []
    if not raw_documented:
        return {"documented": False, "undocumented_fields": []}
    documented = set(raw_documented)

    target_payload = response_json
    if (
        isinstance(response_json, dict)
        and not any(key in documented or any(d.startswith(f"{key}.") for d in documented) for key in response_json)
    ):
        for env in _ENV_WRAPPERS:
            if env in response_json and isinstance(response_json[env], (dict, list)):
                target_payload = response_json[env]
                break

    actual_paths = _collect_actual_paths(target_payload)
    if discrete_branches:
        branch_undocs = [
            _undocumented_fields_for_set(branch_set, actual_paths)
            for branch_set in discrete_branches
        ]
        if any(not lst for lst in branch_undocs):
            return {"documented": True, "undocumented_fields": []}
        best_undoc = min(branch_undocs, key=lambda lst: (len(lst), lst))
        return {"documented": True, "undocumented_fields": best_undoc[:20]}

    return {
        "documented": True,
        "undocumented_fields": _undocumented_fields_for_set(documented, actual_paths)[:20],
    }


def fetch_and_parse_openapi_spec(
    spec_url: str,
    scope_text: str,
    *,
    base_url: str = "",
    deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Safely fetch an in-scope OpenAPI/Swagger spec URL under SSRF/size/deadline controls."""
    if cancel_event is not None and cancel_event.is_set():
        raise AssessmentCancelled("Проверка отменена")
    policy = parse_scope_policy(scope_text)
    parsed = _url(spec_url)
    if not target_in_scope(parsed, policy):
        raise AssessmentInputError("URL OpenAPI отсутствует в разделе «Разрешённые цели» файла SCOPE.md.")
    validate_target_ip_literal(parsed, policy)
    overall_deadline = time.monotonic() + max(0.05, float(deadline_seconds))
    with scoped_ip_policy(policy, parsed), open_http_client() as client:
        try:
            status, headers, body = fetch_http(
                client,
                spec_url,
                "GET",
                {"Accept": "application/json, application/yaml, text/yaml, text/plain"},
                request_deadline=deadline_seconds,
                overall_deadline=overall_deadline,
                cancel_event=cancel_event,
                max_bytes=MAX_OPENAPI_BYTES,
            )
        except SSRFBlockedError as exc:
            raise AssessmentInputError(str(exc)) from exc
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise AssessmentInputError(
                f"Не удалось загрузить OpenAPI-спецификацию: {format_fetch_error(exc)}"
            ) from exc
    if status >= 400:
        raise AssessmentInputError(f"Сервер вернул HTTP {status} при загрузке OpenAPI-спецификации.")
    if len(body) > MAX_OPENAPI_BYTES:
        raise AssessmentInputError("OpenAPI-спецификация превышает допустимый размер.")
    try:
        spec_text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AssessmentInputError("OpenAPI-спецификация должна быть в кодировке UTF-8.") from exc
    return parse_openapi_spec(spec_text, base_url=base_url or spec_url)
