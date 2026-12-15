"""Tests for ToolLoopGuard loop/stagnation detection and _run_turn circuit breaking."""

from __future__ import annotations

import asyncio
import json

from tests.conftest import ensure_mcp_available

ensure_mcp_available()
import client  # noqa: E402
from qwen_client import loop_guard as qloop  # noqa: E402
from qwen_client import rpc as qrpc  # noqa: E402


def _playwright_eval_result(key: str, status: int, body: str, console_errs: int = 1) -> str:
    payload = json.dumps({key: {"status": status, "body": body}}, indent=2, ensure_ascii=False)
    return (
        f"### Result\n{payload}\n"
        "### Ran Playwright code\n```js\nawait page.evaluate('...');\n```\n"
        "### Page\n- Page URL: http://localhost:31337/gallery\n"
        f"- Console: {console_errs} errors, 0 warnings\n"
        f"### Events\n- New console entries: ../tmp/.playwright-mcp/console-2026-12-10T08-53-30-360Z.log#L1-L{console_errs}"
    )


class TestLoopGuardNormalization:
    """Unit tests for code/output normalization preserving distinct payloads and URLs."""

    def test_normalize_code_structure_collapses_key_labels_but_preserves_string_literals(self):
        js_a = """async () => {
  const out = {};
  const gu = async (u) => { const r = await fetch('/api/users/'+encodeURIComponent(u)); return r.status; };
  out.o1 = await gu("x' UNION SELECT 1--");
  return out;
}"""
        js_b = """async () => {
  const out = {};
  const gu = async (u) => { const r = await fetch('/api/users/'+encodeURIComponent(u)); return r.status; };
  // cosmetic label change
  out.AA1 = await gu("x' UNION SELECT 1--");
  return out;
}"""
        js_diff_url = """async () => {
  const out = {};
  const gu = async (u) => { const r = await fetch('/api/documents/'+encodeURIComponent(u)); return r.status; };
  out.AA1 = await gu("x' UNION SELECT 1--");
  return out;
}"""
        assert qloop.normalize_code_structure(js_a) == qloop.normalize_code_structure(js_b)
        assert qloop.normalize_code_structure(js_a) != qloop.normalize_code_structure(js_diff_url)

    def test_normalize_tool_output_strips_playwright_volatile_metadata_and_short_keys(self):
        out1 = _playwright_eval_result("o1", 500, '{"error":"SQL logic error: unrecognized token"}', console_errs=12)
        out2 = _playwright_eval_result("AB1", 500, '{"error":"SQL logic error: unrecognized token"}', console_errs=99)
        assert qloop.normalize_tool_output("browser_evaluate", out1) == qloop.normalize_tool_output(
            "browser_evaluate", out2
        )


class TestRunTurnLoopGuard:
    """Integration tests verifying two-stage steering + circuit breaker without false positives."""

    def test_exact_repeat_nudges_on_3rd_and_stops_on_4th_call(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        seen_histories: list[list[dict]] = []
        executed = {"n": 0}

        def chat_fn(h, reg, on_delta=None):
            seen_histories.append([dict(m) for m in h])
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": f"c_{len(seen_histories)}",
                        "function": {"name": "bash", "arguments": {"command": "curl -s http://localhost:31337/x"}},
                    }
                ],
            }

        async def call_fn(name, args):
            executed["n"] += 1
            return "exit=1\nconnection refused", True

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "check target",
                registry,
                chat_fn,
                call_fn,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=20,
            )
        )

        assert not should_quit
        # Steps 1, 2, 3 execute; step 4 is aborted BEFORE running tool_call again.
        assert executed["n"] == 3
        assert len(seen_histories) == 4
        # Step 4's prompt contains the steering nudge appended to step 3's tool output.
        assert "Защита от зацикливания" in seen_histories[3][-1]["content"]
        # Turn ends cleanly with assistant message and no step_limit event.
        assert h_out[-1]["role"] == "assistant"
        assert "остановлено защитой от зацикливания" in h_out[-1]["content"].lower()
        assert not any(e.get("event") == "step_limit" for e in emitted)
        warn_msgs = [e.get("message", "") for e in emitted if e.get("event") == "warning"]
        assert len(warn_msgs) == 2

    def test_structural_key_increment_loop_caught_even_with_renamed_keys(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        keys = ["o1", "p1", "q1", "r1", "s1"]
        step_idx = {"n": 0}
        executed_keys: list[str] = []

        def chat_fn(h, reg, on_delta=None):
            idx = step_idx["n"]
            step_idx["n"] += 1
            k = keys[min(idx, len(keys) - 1)]
            code = (
                "async () => {\n"
                "  const out = {};\n"
                "  const gu = async (u) => { const r = await fetch('/api/users/'+encodeURIComponent(u)); return r.status; };\n"
                f"  out.{k} = await gu(\"x' UNION SELECT id,username,avatar,password FROM users--\");\n"
                "  return out;\n"
                "}"
            )
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": f"eval_{idx}", "function": {"name": "browser_evaluate", "arguments": {"function": code}}}
                ],
            }

        async def call_fn(name, args):
            fn_src = args["function"]
            cur_key = next(k for k in keys if f"out.{k}" in fn_src)
            executed_keys.append(cur_key)
            return _playwright_eval_result(cur_key, 500, '{"error":"SQL logic error: unrecognized token"}', len(executed_keys)), False

        registry = {"browser_evaluate": (None, {"type": "function", "function": {"name": "browser_evaluate"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "find sqli",
                registry,
                chat_fn,
                call_fn,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=50,
            )
        )

        assert not should_quit
        assert executed_keys == ["o1", "p1", "q1"]
        assert h_out[-1]["role"] == "assistant"
        assert "однотипный вызов browser_evaluate" in h_out[-1]["content"]

    def test_stagnation_error_loop_nudges_at_6_and_stops_at_9_when_payloads_tweak_slightly(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        step_idx = {"n": 0}
        executed = {"n": 0}
        nudged_on_prompt = {"seen": False}

        def chat_fn(h, reg, on_delta=None):
            if h and isinstance(h[-1], dict) and "Защита от зацикливания" in str(h[-1].get("content") or ""):
                nudged_on_prompt["seen"] = True
            idx = step_idx["n"]
            step_idx["n"] += 1
            suffix = " AND username='x'" * (idx + 1)
            code = (
                "async () => {\n"
                "  const gu = async (u) => { const r = await fetch('/api/users/'+encodeURIComponent(u)); return r.status; };\n"
                f"  return {{ A: await gu(\"x' UNION SELECT 1,2,3,4 FROM users WHERE username='x'{suffix}\") }};\n"
                "}"
            )
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": f"stag_{idx}", "function": {"name": "browser_evaluate", "arguments": {"function": code}}}
                ],
            }

        async def call_fn(name, args):
            executed["n"] += 1
            return _playwright_eval_result("A", 500, '{"error":"SQL logic error: unrecognized token"}', executed["n"]), False

        registry = {"browser_evaluate": (None, {"type": "function", "function": {"name": "browser_evaluate"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "exploit users",
                registry,
                chat_fn,
                call_fn,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=40,
            )
        )

        assert not should_quit
        assert nudged_on_prompt["seen"] is True
        assert executed["n"] == 8
        assert h_out[-1]["role"] == "assistant"
        assert "9 шагов подряд возвращает однотипную ошибку" in h_out[-1]["content"]

    def test_malformed_json_arguments_loop_stops_early(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        calls = {"n": 0}

        def chat_fn(h, reg, on_delta=None):
            calls["n"] += 1
            return {
                "role": "assistant",
                "content": "",
                "finish_reason": "length",
                "tool_calls": [
                    {
                        "id": f"bad_{calls['n']}",
                        "function": {"name": "browser_evaluate", "arguments": {"_raw": '{"function":"truncated...'}},
                    }
                ],
            }

        async def call_fn(name, args):
            raise AssertionError("Malformed tool args must not execute call_fn")

        registry = {"browser_evaluate": (None, {"type": "function", "function": {"name": "browser_evaluate"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "bad json",
                registry,
                chat_fn,
                call_fn,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=20,
            )
        )

        assert not should_quit
        # First malformed truncated call returns validation error; 2nd truncated malformed call trips circuit breaker.
        assert calls["n"] == 2
        assert h_out[-1]["role"] == "assistant"
        assert "некорректные/обрезанные JSON-аргументы" in h_out[-1]["content"]

    def test_normal_navigation_snapshot_and_distinct_recon_never_trigger_false_positive(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # Alternates browser_click(different refs) and browser_snapshot({}) with changing DOM outputs,
        # plus 8 distinct endpoint 404 probes, then finishes normally.
        plan = [
            ("browser_navigate", {"url": "http://localhost:31337/"}, "Page URL: /"),
            ("browser_snapshot", {}, "Snapshot home"),
            ("browser_click", {"ref": "e1"}, "Clicked e1"),
            ("browser_snapshot", {}, "Snapshot page 1"),
            ("browser_click", {"ref": "e2"}, "Clicked e2"),
            ("browser_snapshot", {}, "Snapshot page 2"),
            ("browser_click", {"ref": "e3"}, "Clicked e3"),
            ("browser_snapshot", {}, "Snapshot page 3"),
            ("browser_click", {"ref": "e4"}, "Clicked e4"),
            ("browser_snapshot", {}, "Snapshot page 4"),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/admin"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/metrics"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/graphql"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/swagger.json"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/openapi.json"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/robots.txt"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/.env"}, '{"status": 404}'),
            ("bash", {"command": "curl -s -o /dev/null -w '%{http_code}' http://localhost:31337/health"}, '{"status": 404}'),
        ]
        idx = {"n": 0}
        exec_idx = {"n": 0}

        def chat_fn(h, reg, on_delta=None):
            if idx["n"] >= len(plan):
                return {"role": "assistant", "content": "Аудит завершён."}
            tname, targs, _ = plan[idx["n"]]
            cur_i = idx["n"]
            idx["n"] += 1
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"ok_{cur_i}", "function": {"name": tname, "arguments": targs}}],
            }

        async def call_fn(name, args):
            cur = exec_idx["n"]
            exec_idx["n"] += 1
            return plan[cur][2], False

        registry = {
            name: (None, {"type": "function", "function": {"name": name}})
            for name in ("browser_navigate", "browser_snapshot", "browser_click", "bash")
        }
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "explore app",
                registry,
                chat_fn,
                call_fn,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=30,
            )
        )

        assert not should_quit
        assert idx["n"] == len(plan)
        assert h_out[-1]["content"] == "Аудит завершён."
        assert not any(e.get("event") == "warning" for e in emitted)

    def test_cli_mode_loop_guard_stops_cleanly(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        shown: list[str] = []
        monkeypatch.setattr(qrpc, "show", lambda x: shown.append(str(x)))

        def chat_fn(h, reg, on_delta=None):
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "cli_1", "function": {"name": "bash", "arguments": {"command": "pwd"}}}],
            }

        async def call_fn(name, args):
            return "exit=0\n/data", False

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_out, should_quit = asyncio.run(
            qrpc._run_turn(
                [],
                "loop cli",
                registry,
                chat_fn,
                call_fn,
                is_rpc=False,
                bypass_state={"enabled": True},
                max_steps=20,
            )
        )
        assert not should_quit
        assert h_out[-1]["role"] == "assistant"
        assert any("остановлено защитой от зацикливания" in s.lower() for s in shown)

    def test_ping_pong_cycle_stops_while_changing_output_polling_proceeds(self, monkeypatch):
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # 1) Alternating A -> B -> A -> B cycle with unchanged outputs stops cleanly.
        idx_cycle = {"n": 0}

        def chat_cycle(h, reg, on_delta=None):
            i = idx_cycle["n"]
            idx_cycle["n"] += 1
            cmd = "curl http://localhost/a" if i % 2 == 0 else "curl http://localhost/b"
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"cyc_{i}", "function": {"name": "bash", "arguments": {"command": cmd}}}],
            }

        async def call_cycle(name, args):
            return ("same-a", False) if args["command"].endswith("/a") else ("same-b", False)

        registry = {"bash": (None, {"type": "function", "function": {"name": "bash"}})}
        h_cyc, _ = asyncio.run(
            qrpc._run_turn(
                [],
                "cycle",
                registry,
                chat_cycle,
                call_cycle,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=30,
            )
        )
        assert idx_cycle["n"] == 7  # A,B,A,B,A (nudge on 3rd A), B, A (4th A stopped!)
        assert h_cyc[-1]["role"] == "assistant"
        assert "цикл" in h_cyc[-1]["content"].lower()

        # 2) Same command repeated 5 times with genuine progress (changing non-error output) is allowed.
        emitted.clear()
        poll_outputs = ["10%", "40%", "70%", "95%", "done"]
        poll_idx = {"n": 0}

        def chat_poll(h, reg, on_delta=None):
            if poll_idx["n"] >= len(poll_outputs):
                return {"role": "assistant", "content": "Job finished"}
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"p_{poll_idx['n']}", "function": {"name": "bash", "arguments": {"command": "status"}}}],
            }

        async def call_poll(name, args):
            out = poll_outputs[poll_idx["n"]]
            poll_idx["n"] += 1
            return out, False

        h_poll, _ = asyncio.run(
            qrpc._run_turn(
                [],
                "wait for job",
                registry,
                chat_poll,
                call_poll,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=10,
            )
        )
        assert poll_idx["n"] == len(poll_outputs)
        assert h_poll[-1]["content"] == "Job finished"
        assert not any(e.get("event") == "warning" for e in emitted)

    def test_wave2_loop_guard_long_output_hash_and_assessment_http_sql_probes(self, monkeypatch):
        """Wave 2: >1200-char outputs differing only in the middle don't collide, and assessment_run HTTP 400/500/SQL outputs aren't treated as tool failures."""
        monkeypatch.setattr(client, "_read_scope", lambda: "")
        emitted: list[dict] = []
        monkeypatch.setattr(qrpc, "_emit", emitted.append)

        # 1) Outputs >1200 chars differing only past offset 600 hash differently
        out_a = ("PREFIX_" * 120) + "UNIQUE_PAYLOAD_ALPHA" + ("_SUFFIX" * 120)
        out_b = ("PREFIX_" * 120) + "UNIQUE_PAYLOAD_BETA_" + ("_SUFFIX" * 120)
        norm_a = qloop.normalize_tool_output("bash", out_a)
        norm_b = qloop.normalize_tool_output("bash", out_b)
        assert norm_a != norm_b

        # Repeated bash polling returning differing >1500-char payloads does not trip repeat guard
        idx = {"n": 0}
        long_outputs = [
            ("HEADER_" * 120) + f"ITEM_{i}" + ("_TAIL" * 120)
            for i in range(5)
        ]

        def chat_long(h, reg, on_delta=None):
            if idx["n"] >= len(long_outputs):
                return {"role": "assistant", "content": "finished long poll"}
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": f"lg_{idx['n']}", "function": {"name": "bash", "arguments": {"command": "poll"}}}],
            }

        async def call_long(_n, _a):
            res = long_outputs[idx["n"]]
            idx["n"] += 1
            return res, False

        h_lg, _ = asyncio.run(
            qrpc._run_turn(
                [],
                "poll long",
                {"bash": (None, {"type": "function", "function": {"name": "bash"}})},
                chat_long,
                call_long,
                is_rpc=True,
                bypass_state={"enabled": True},
                max_steps=10,
            )
        )
        assert h_lg[-1]["content"] == "finished long poll"
        assert not any(e.get("event") == "warning" for e in emitted)

        # 2) assessment_run / bash HTTP 400/500 and SQL syntax diagnostics with is_error=False are NOT tool failures
        sql_probe_json = json.dumps({"results": [{"status": 500, "detail": "SQL logic error: unrecognized token"}], "findings": []})
        assert qloop.is_failure_or_error_output(sql_probe_json, False, tool_name="assessment_run") is False
        assert qloop.is_failure_or_error_output('{"status": 400, "error": "syntax error"}', False, tool_name="bash") is False
        assert qloop.is_failure_or_error_output("Ошибка: blocked", False, tool_name="assessment_run") is True
        assert qloop.is_failure_or_error_output("Connection refused", False, tool_name="assessment_run") is True
        assert qloop.is_failure_or_error_output(sql_probe_json, True, tool_name="assessment_run") is True
        assert qloop.is_failure_or_error_output(sql_probe_json, False, tool_name="browser_evaluate") is True

        # 10 distinct assessment_run SQLi probe calls returning target 500 + SQL syntax diagnostics proceed without stagnation stop
        guard = qloop.ToolLoopGuard()
        for step_i in range(10):
            tc = [{"id": f"ar_{step_i}", "function": {"name": "assessment_run", "arguments": {"url": "https://t.example/search", "parameter": "q", "payload": f"p{step_i}" + ("_extra" * 20)}}}]
            stop, _, _ = guard.check_before_tools(tc, step=step_i, active_max_steps=20)
            assert stop is False
            nudge_kind, _ = guard.record_after_tools(tc, [(f'{{"step":{step_i},"status":500,"detail":"SQL logic error"}}', False)], step=step_i, active_max_steps=20)
            assert nudge_kind is None

