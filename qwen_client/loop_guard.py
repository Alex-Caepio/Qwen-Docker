"""Loop and stagnation detection for multi-step LLM tool execution."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from difflib import SequenceMatcher
import hashlib
import json
import re
from typing import Iterable

_SHORT_MEMBER_ASSIGN_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_]{0,12})(?=\s*=)")
_OBJ_KEY_RE = re.compile(r"(^|[{,])\s*([A-Za-z_][A-Za-z0-9_]{0,12})\s*:")
_JSON_SHORT_KEY_RE = re.compile(r'(")([A-Za-z]{1,4}\d{0,3})("\s*:)')
_LOG_LINE_REF_RE = re.compile(r"#L\d+(?:-L\d+)?\b")
_CONSOLE_COUNT_RE = re.compile(r"Console:\s*\d+\s+errors?,\s*\d+\s+warnings?")
_PLAYWRIGHT_SNAPSHOT_TS_RE = re.compile(r"page-\d{4}-\d{2}-\d{2}T[\d-]+Z\.yml")
_PLAYWRIGHT_CONSOLE_TS_RE = re.compile(r"console-\d{4}-\d{2}-\d{2}T[\d-]+Z\.log")
_HTTP_ERR_STATUS_RE = re.compile(r'"status"\s*:\s*(?:400|405|422|429|5\d\d)\b')
_TOOL_INFRA_FAILURE_RE = re.compile(
    r"(?:"
    r"\[MCP error\]"
    r"|Connection refused"
    r"|ECONNREFUSED"
    r"|ETIMEDOUT"
    r"|Bad Gateway"
    r"|Gateway Time-?out"
    r"|Traceback \(most recent call last\)"
    r")",
    re.IGNORECASE,
)
_SQL_DIAGNOSTIC_RE = re.compile(
    r"(?:SQL logic error|syntax error|unrecognized token)",
    re.IGNORECASE,
)


def _split_code_segments(
    text: str, *, is_shell: bool = False
) -> list[tuple[bool, str]]:
    """Split code into (is_string_literal, chunk) segments while stripping comments outside quotes."""
    segments: list[tuple[bool, str]] = []
    buf: list[str] = []
    n = len(text)
    i = 0
    quote: str | None = None

    def _flush(is_str: bool) -> None:
        if buf:
            segments.append((is_str, "".join(buf)))
            buf.clear()

    while i < n:
        ch = text[i]
        if quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                _flush(True)
                quote = None
            i += 1
            continue

        if ch in ('"', "'", "`"):
            _flush(False)
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if not is_shell and ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            buf.append(" ")
            continue

        if not is_shell and ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            buf.append(" ")
            continue

        if is_shell and ch == "#" and (i == 0 or text[i - 1].isspace()):
            i += 1
            while i < n and text[i] != "\n":
                i += 1
            buf.append(" ")
            continue

        buf.append(ch)
        i += 1

    _flush(quote is not None)
    return segments


def normalize_code_structure(text: str, *, is_shell: bool = False) -> str:
    """Normalize comments, whitespace, and (for JS) result-map keys while keeping string literals intact."""
    if not text:
        return ""
    out_parts: list[str] = []
    for is_str, seg in _split_code_segments(text, is_shell=is_shell):
        if is_str:
            out_parts.append(seg)
            continue
        cleaned = seg
        if not is_shell:
            cleaned = _SHORT_MEMBER_ASSIGN_RE.sub("._", cleaned)
            cleaned = _OBJ_KEY_RE.sub(r"\1 _:", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned:
            out_parts.append(cleaned)
    return " ".join(out_parts).strip()


def _parse_args_obj(raw_args) -> tuple[dict | None, str, bool]:
    """Return (parsed_dict_or_none, raw_text, is_malformed)."""
    if raw_args is None:
        return {}, "", False
    if isinstance(raw_args, dict):
        if "_raw" in raw_args:
            return None, str(raw_args.get("_raw") or ""), True
        return raw_args, json.dumps(raw_args, sort_keys=True, ensure_ascii=False), False
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}, "", False
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return None, stripped, True
        if isinstance(parsed, dict):
            return parsed, json.dumps(parsed, sort_keys=True, ensure_ascii=False), False
        return None, stripped, True
    return None, str(raw_args), True


def _structural_args_repr(tool_name: str, parsed: dict | None, raw_text: str) -> str:
    """Build a normalized structural representation of tool call arguments."""
    if parsed is None:
        return normalize_code_structure(raw_text, is_shell=(tool_name == "bash"))
    norm_dict: dict = {}
    for k in sorted(parsed.keys()):
        v = parsed[k]
        if isinstance(v, str) and tool_name == "browser_evaluate" and k == "function":
            norm_dict[k] = normalize_code_structure(v, is_shell=False)
        elif isinstance(v, str) and tool_name == "bash" and k == "command":
            norm_dict[k] = normalize_code_structure(v, is_shell=True)
        elif isinstance(v, str):
            norm_dict[k] = re.sub(r"\s+", " ", v.strip())
        else:
            norm_dict[k] = v
    return json.dumps(norm_dict, sort_keys=True, ensure_ascii=False)


def normalize_tool_output(tool_name: str, output: str) -> str:
    """Normalize volatile footers and counter-like JSON keys in tool outputs for comparison."""
    text = str(output or "").strip()
    if not text:
        return ""
    if tool_name == "browser_evaluate" and "\n### Ran Playwright code" in text:
        head = text.split("\n### Ran Playwright code", 1)[0].strip()
        if head:
            text = head
    elif tool_name.startswith("browser_"):
        text = _CONSOLE_COUNT_RE.sub("Console: <counts>", text)
        text = _LOG_LINE_REF_RE.sub("#L<n>", text)
        text = _PLAYWRIGHT_SNAPSHOT_TS_RE.sub("page-<ts>.yml", text)
        text = _PLAYWRIGHT_CONSOLE_TS_RE.sub("console-<ts>.log", text)
    text = _JSON_SHORT_KEY_RE.sub(r"\1_\3", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= 1200:
        return text
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{text[:600]}...[{len(text)}:{digest}]...{text[-400:]}"


def is_failure_or_error_output(
    output: str, is_error: bool, *, tool_name: str = ""
) -> bool:
    """Return True if a tool result represents an execution error, rejection, or browser failure."""
    if is_error:
        return True
    text = str(output or "")
    stripped = text.lstrip()
    if stripped.startswith(("Ошибка:", "[MCP error]", "Отказано")):
        return True
    head = text.split("\n### Ran Playwright code", 1)[0]
    if _TOOL_INFRA_FAILURE_RE.search(head):
        return True
    # Security scanners (assessment_run) and shell HTTP probes expect target 4xx/5xx/SQL diagnostics as data, not tool failures.
    if tool_name == "browser_evaluate":
        if _HTTP_ERR_STATUS_RE.search(head) or _SQL_DIAGNOSTIC_RE.search(head):
            return True
    elif tool_name == "" and (_HTTP_ERR_STATUS_RE.search(head) or _SQL_DIAGNOSTIC_RE.search(head)):
        return True
    return False


def _is_malformed_args_output(output: str) -> bool:
    text = str(output or "").lstrip()
    return text.startswith(
        (
            "Ошибка: некорректные JSON-аргументы",
            "Ошибка: аргументы инструмента",
            "Ошибка: некорректный тип аргументов",
        )
    )


def _arg_similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    # Quick bound to avoid expensive SequenceMatcher on huge identical-prefix payloads.
    sa = a[:1600]
    sb = b[:1600]
    return SequenceMatcher(None, sa, sb).ratio()


@dataclass(frozen=True)
class _StepSignature:
    exact: tuple[tuple[str, str], ...]
    structural: tuple[tuple[str, str], ...]
    tool_names: tuple[str, ...]
    single_struct_arg: str
    has_malformed: bool


@dataclass
class _RecordedStep:
    sig: _StepSignature
    norm_outputs: tuple[str, ...]
    has_failure: bool
    has_malformed_err: bool


class ToolLoopGuard:
    """Detects repetitive/stagnant tool-call loops, injects steering nudges, and trips circuit breaker."""

    EXACT_NUDGE_STREAK = 3
    EXACT_STOP_STREAK = 4
    WINDOW_SIZE = 8
    WINDOW_NUDGE_COUNT = 3
    WINDOW_STOP_COUNT = 4
    STAGNATION_NUDGE_STREAK = 6
    STAGNATION_STOP_STREAK = 9
    STAGNATION_MIN_SIMILARITY = 0.78
    STAGNATION_MAX_DISTINCT_OUTPUTS = 2
    MALFORMED_NUDGE_STREAK = 2
    MALFORMED_STOP_STREAK = 3

    def __init__(self) -> None:
        self._history: deque[_RecordedStep] = deque(maxlen=24)
        self._exact_streak = 0
        self._struct_streak = 0
        self._malformed_streak = 0
        self._stagnation_streak = 0
        self._stagnation_tool: str | None = None
        self._stagnation_outputs: set[str] = set()
        self._last_exact_sig: tuple[tuple[str, str], ...] | None = None
        self._last_struct_sig: tuple[tuple[str, str], ...] | None = None
        self._last_norm_outputs: tuple[str, ...] | None = None
        self._nudged_exact = False
        self._nudged_window_sigs: set[tuple[tuple[str, str], ...]] = set()
        self._nudged_stagnation = False
        self._nudged_malformed = False

    @staticmethod
    def build_step_signature(tool_calls: Iterable[dict]) -> _StepSignature:
        exact_parts: list[tuple[str, str]] = []
        struct_parts: list[tuple[str, str]] = []
        names: list[str] = []
        has_malformed = False
        for call in tool_calls:
            if not isinstance(call, dict):
                continue
            fn = call.get("function") if isinstance(call.get("function"), dict) else {}
            name = str(fn.get("name") or "")
            parsed, raw_text, malformed = _parse_args_obj(fn.get("arguments"))
            if malformed:
                has_malformed = True
            exact_parts.append((name, raw_text))
            struct_parts.append((name, _structural_args_repr(name, parsed, raw_text)))
            names.append(name)
        single_arg = struct_parts[0][1] if len(struct_parts) == 1 else ""
        return _StepSignature(
            exact=tuple(exact_parts),
            structural=tuple(struct_parts),
            tool_names=tuple(names),
            single_struct_arg=single_arg,
            has_malformed=has_malformed,
        )

    def _recent_matching_outputs_unchanged(
        self, sig: _StepSignature, *, use_structural: bool
    ) -> int:
        """Count trailing occurrences in recent window whose normalized outputs match the latest one."""
        target = sig.structural if use_structural else sig.exact
        matched_outputs: list[tuple[str, ...]] = []
        for rec in list(self._history)[-self.WINDOW_SIZE :]:
            rec_key = rec.sig.structural if use_structural else rec.sig.exact
            if rec_key == target:
                matched_outputs.append(rec.norm_outputs)
        if not matched_outputs:
            return 0
        latest_out = matched_outputs[-1]
        trailing = 0
        for out in reversed(matched_outputs):
            if out == latest_out:
                trailing += 1
            else:
                break
        return trailing

    def check_before_tools(
        self,
        tool_calls: list[dict],
        *,
        step: int,
        active_max_steps: int,
        truncated: bool = False,
    ) -> tuple[bool, str | None, str | None]:
        """Evaluate pending tool_calls; return (should_stop, loop_kind, stop_notice)."""
        if not tool_calls:
            return False, None, None
        sig = self.build_step_signature(tool_calls)
        tools_label = ", ".join(dict.fromkeys(sig.tool_names)) or "инструмент"

        if sig.has_malformed:
            if self._malformed_streak + 1 >= self.MALFORMED_STOP_STREAK or (
                truncated and self._malformed_streak >= 1
            ):
                return (
                    True,
                    "malformed_args",
                    (
                        f"Выполнение остановлено защитой от зацикливания: инструмент {tools_label} "
                        "повторно получил некорректные/обрезанные JSON-аргументы без прогресса."
                    ),
                )

        if self._exact_streak >= self.EXACT_STOP_STREAK - 1 and sig.exact == self._last_exact_sig:
            if self._nudged_exact or step + 1 < active_max_steps:
                return (
                    True,
                    "exact_repeat",
                    (
                        f"Выполнение остановлено защитой от зацикливания: модель {self._exact_streak + 1} "
                        f"раза подряд вызвала {tools_label} с идентичными аргументами и тем же результатом."
                    ),
                )

        if self._struct_streak >= self.EXACT_STOP_STREAK - 1 and sig.structural == self._last_struct_sig:
            if self._nudged_exact or step + 1 < active_max_steps:
                return (
                    True,
                    "structural_repeat",
                    (
                        f"Выполнение остановлено защитой от зацикливания: модель {self._struct_streak + 1} "
                        f"шага подряд повторяет однотипный вызов {tools_label} без изменения результата."
                    ),
                )

        win_matches = max(
            self._recent_matching_outputs_unchanged(sig, use_structural=False),
            self._recent_matching_outputs_unchanged(sig, use_structural=True),
        )
        if win_matches >= self.WINDOW_STOP_COUNT - 1 and (
            sig.structural in self._nudged_window_sigs or sig.exact in self._nudged_window_sigs
        ):
            return (
                True,
                "cycle_repeat",
                (
                    f"Выполнение остановлено защитой от зацикливания: обнаружен повторяющийся цикл "
                    f"вызовов {tools_label} без нового результата."
                ),
            )

        if (
            self._nudged_stagnation
            and self._stagnation_streak >= self.STAGNATION_STOP_STREAK - 1
            and len(sig.tool_names) == 1
            and sig.tool_names[0] == self._stagnation_tool
            and self._history
            and _arg_similarity(self._history[-1].sig.single_struct_arg, sig.single_struct_arg)
            >= self.STAGNATION_MIN_SIMILARITY
        ):
            return (
                True,
                "stagnation",
                (
                    f"Выполнение остановлено защитой от зацикливания: инструмент {tools_label} "
                    f"уже {self._stagnation_streak + 1} шагов подряд возвращает однотипную ошибку "
                    "по одной и той же цели без прогресса."
                ),
            )

        return False, None, None

    def record_after_tools(
        self,
        tool_calls: list[dict],
        tool_results: list[tuple[str, bool]],
        *,
        step: int,
        active_max_steps: int,
    ) -> tuple[str | None, str | None]:
        """Record completed step results and return optional (nudge_kind, nudge_text) for history."""
        if not tool_calls or len(tool_calls) != len(tool_results):
            return None, None

        sig = self.build_step_signature(tool_calls)
        norm_outputs = tuple(
            normalize_tool_output(name, out)
            for name, (out, _err) in zip(sig.tool_names, tool_results)
        )
        has_failure = any(
            is_failure_or_error_output(out, is_err, tool_name=name)
            for name, (out, is_err) in zip(sig.tool_names, tool_results)
        )
        has_malformed_err = sig.has_malformed or any(
            _is_malformed_args_output(out) for out, _err in tool_results
        )

        # Update consecutive exact / structural streaks only when output didn't advance.
        same_out_as_prev = (
            self._last_norm_outputs is not None and norm_outputs == self._last_norm_outputs
        )
        if sig.exact == self._last_exact_sig and (same_out_as_prev or has_failure):
            self._exact_streak += 1
        else:
            self._exact_streak = 1

        if sig.structural == self._last_struct_sig and (same_out_as_prev or has_failure):
            self._struct_streak += 1
        else:
            self._struct_streak = 1
        if self._exact_streak == 1 and self._struct_streak == 1:
            self._nudged_exact = False

        if has_malformed_err:
            self._malformed_streak += 1
        else:
            self._malformed_streak = 0
            self._nudged_malformed = False

        # Update single-tool failure stagnation streak.
        prev_rec = self._history[-1] if self._history else None
        if (
            len(sig.tool_names) == 1
            and has_failure
            and prev_rec is not None
            and len(prev_rec.sig.tool_names) == 1
            and prev_rec.sig.tool_names[0] == sig.tool_names[0]
            and prev_rec.has_failure
            and _arg_similarity(prev_rec.sig.single_struct_arg, sig.single_struct_arg)
            >= self.STAGNATION_MIN_SIMILARITY
        ):
            candidate_outputs = set(self._stagnation_outputs) | set(norm_outputs)
            if len(candidate_outputs) <= self.STAGNATION_MAX_DISTINCT_OUTPUTS:
                self._stagnation_streak += 1
                self._stagnation_tool = sig.tool_names[0]
                self._stagnation_outputs = candidate_outputs
            else:
                self._stagnation_streak = 1
                self._stagnation_tool = sig.tool_names[0]
                self._stagnation_outputs = set(norm_outputs)
                self._nudged_stagnation = False
        elif len(sig.tool_names) == 1 and has_failure:
            self._stagnation_streak = 1
            self._stagnation_tool = sig.tool_names[0]
            self._stagnation_outputs = set(norm_outputs)
            self._nudged_stagnation = False
        else:
            self._stagnation_streak = 0
            self._stagnation_tool = None
            self._stagnation_outputs = set()
            self._nudged_stagnation = False

        self._last_exact_sig = sig.exact
        self._last_struct_sig = sig.structural
        self._last_norm_outputs = norm_outputs
        self._history.append(
            _RecordedStep(
                sig=sig,
                norm_outputs=norm_outputs,
                has_failure=has_failure,
                has_malformed_err=has_malformed_err,
            )
        )

        # Avoid altering final step output when a tiny max_steps test budget is already ending.
        if step + 1 >= active_max_steps:
            return None, None

        tools_label = ", ".join(dict.fromkeys(sig.tool_names)) or "инструмент"

        if (
            not self._nudged_malformed
            and self._malformed_streak >= self.MALFORMED_NUDGE_STREAK
        ):
            self._nudged_malformed = True
            return (
                "malformed_args",
                (
                    "\n\n[Защита от зацикливания: аргументы инструмента уже 2 шага подряд "
                    "не проходят валидацию JSON. Уменьши размер аргументов или смени подход.]"
                ),
            )

        if not self._nudged_exact and (
            self._exact_streak >= self.EXACT_NUDGE_STREAK
            or self._struct_streak >= self.EXACT_NUDGE_STREAK
        ):
            self._nudged_exact = True
            return (
                "repeat",
                (
                    f"\n\n[Защита от зацикливания: инструмент {tools_label} уже "
                    f"{max(self._exact_streak, self._struct_streak)} раза подряд вызывается "
                    "с одинаковыми/однотипными параметрами и даёт тот же результат. "
                    "НЕ повторяй этот вызов ещё раз — смени гипотезу, перейди к другой поверхности/инструменту "
                    "или подведи итог.]"
                ),
            )

        win_matches = max(
            self._recent_matching_outputs_unchanged(sig, use_structural=False),
            self._recent_matching_outputs_unchanged(sig, use_structural=True),
        )
        if (
            win_matches >= self.WINDOW_NUDGE_COUNT
            and sig.structural not in self._nudged_window_sigs
            and sig.exact not in self._nudged_window_sigs
        ):
            self._nudged_window_sigs.add(sig.structural)
            self._nudged_window_sigs.add(sig.exact)
            return (
                "cycle",
                (
                    f"\n\n[Защита от зацикливания: замечен повторяющийся цикл одинаковых вызовов "
                    f"{tools_label} с неизменным результатом. Измени стратегию, цель или заверши проверку.]"
                ),
            )

        if (
            not self._nudged_stagnation
            and self._stagnation_streak >= self.STAGNATION_NUDGE_STREAK
        ):
            self._nudged_stagnation = True
            return (
                "stagnation",
                (
                    f"\n\n[Защита от зацикливания: последние {self._stagnation_streak} шагов "
                    f"через {tools_label} по одной цели возвращают однотипную ошибку без прогресса. "
                    "Не перебирай похожие payload'ы вслепую — пересмотри гипотезу (например, синтаксический контекст), "
                    "переключись на другие эндпоинты/assessment_run или зафиксируй уже подтверждённые находки.]"
                ),
            )

        return None, None


__all__ = [
    "ToolLoopGuard",
    "is_failure_or_error_output",
    "normalize_code_structure",
    "normalize_tool_output",
]
