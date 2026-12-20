import pytest

from qwen_ui_server import AppController
from qwen_ui_server.chat_usage import normalize_evicted_usage, report, summarize
from qwen_ui_server.constants import MAX_MESSAGES, now_utc_iso


def test_usage_cache_and_budget(tmp_path):
    path = tmp_path / "chat.db"
    ctrl = AppController(base_dir=tmp_path, state_file=path)
    model = ctrl.chat_settings.usage_report()["model"]
    ctrl._messages = [{"role": "assistant", "usage_date": now_utc_iso()[:10],
                       "usage": {"prompt_tokens": 1_000_000, "cached_tokens": 500_000, "completion_tokens": 50_000}}]
    assert ctrl.chat_settings.usage_report()["incomplete"]
    rates = {"model": model, "input": 1, "output": 10, "cached": 0, "daily": 1.25, "monthly": 5}
    assert ctrl.chat_settings.set_rates({**rates, "input": -1})[0] == 400
    assert ctrl.chat_settings.set_rates({**rates, "daily": True})[0] == 400
    assert ctrl.chat_settings.set_rates({**rates, "model": "other"})[0] == 400
    assert ctrl.chat_settings.set_rates({**rates, "model": "unknown/gpt-4"})[0] == 400
    # Valid non-active provider/model keys can also be configured cleanly
    alt_status, alt_data = ctrl.chat_settings.set_rates({**rates, "model": "openai/gpt-4o", "input": 2.5, "output": 10})
    assert alt_status == 200 and alt_data["model"] == model
    status, data = ctrl.chat_settings.set_rates(rates)
    assert status == 200 and data["costs"]["daily"] == 1
    assert data["warnings"] and not data["blocked"]
    assert ctrl.save_current_session()[0] == 200
    assert ctrl.chat_settings.usage_report()["costs"]["monthly"] == 1
    assert ctrl.new_chat()[0] == 200
    restored = AppController(base_dir=tmp_path, state_file=path)
    assert restored.chat_settings.usage_report()["costs"] == {"daily": 1, "monthly": 1, "session": 0}
    assert restored.chat_settings.set_rates({**rates, "daily": 1})[1]["blocked"]
    status, data = restored.send_prompt("hello")
    assert status == 409 and "бюджет" in data["error"]


@pytest.fixture
def overflowing_chat(tmp_path, monkeypatch):
    monkeypatch.setattr("qwen_ui_server.chat_settings.now_utc_iso", lambda: "2026-02-01T12:00:00.000Z")
    ctrl = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db")
    model = ctrl.chat_settings.usage_report()["model"]
    rates = {"model": model, "input": 1, "output": 1, "cached": 0, "daily": 1.501, "monthly": 2.001}
    assert ctrl.chat_settings.set_rates(rates)[0] == 200

    def append_turn(index):
        with ctrl._lock:
            ctrl._append_message_unlocked({"id": f"u{index}", "role": "user", "content": "question"})
            ctrl._append_message_unlocked({
                "id": f"a{index}", "role": "assistant", "content": "answer",
                "usage_date": "2026-02-01", "usage_model": model,
                "usage": {"prompt_tokens": 1000, "cached_tokens": 500, "completion_tokens": 1000},
            })

    # Each turn costs $0.0015. Only the 1001st turn crosses the daily limit.
    for index in range(1000):
        append_turn(index)
    assert len(ctrl._messages) == MAX_MESSAGES
    assert not ctrl.chat_settings.usage_report()["blocked"]
    append_turn(1000)
    assert len(ctrl._messages) == MAX_MESSAGES and ctrl._messages[0]["id"] == "u1"
    return ctrl, rates


def test_evicted_turn_still_counts_toward_daily_budget(overflowing_chat, monkeypatch):
    ctrl, _ = overflowing_chat
    usage = ctrl.chat_settings.usage_report()
    assert usage["costs"] == {"daily": 1.5015, "monthly": 1.5015, "session": 1.5015}
    assert usage["requests"] == 1001 and usage["cached"] == 500_500
    assert usage["blocked"]
    status, data = ctrl.send_prompt("next")
    assert status == 409 and "бюджет" in data["error"]
    monkeypatch.setattr("qwen_ui_server.chat_settings.now_utc_iso", lambda: "2026-02-02T00:00:00.000Z")
    tomorrow = ctrl.chat_settings.usage_report()
    assert not tomorrow["blocked"]
    assert tomorrow["costs"] == {"daily": 0, "monthly": 1.5015, "session": 1.5015}


def test_evicted_usage_survives_restart_repricing_and_archiving(tmp_path, overflowing_chat):
    ctrl, rates = overflowing_chat
    sid = ctrl._active_session_id
    assert ctrl.persist_state()
    assert ctrl.persist_state(force=True)
    restored = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db")
    assert restored.chat_settings.usage_report()["requests"] == 1001
    assert restored.new_chat()[0] == 200
    # Charge for cached input too. Only the monthly limit should now block.
    status, data = restored.chat_settings.set_rates({**rates, "cached": 1, "daily": 3})
    assert status == 200 and data["blocked"]
    assert data["costs"] == {"daily": 2.002, "monthly": 2.002, "session": 0}
    assert restored.load_session(sid)[0] == 200
    assert restored.chat_settings.usage_report()["costs"]["session"] == 2.002
    assert restored.delete_session(sid)[0] == 200
    cleared = restored.chat_settings.usage_report()
    assert not cleared["blocked"] and cleared["costs"] == {"daily": 0, "monthly": 0, "session": 0}


def test_json_migration_preserves_evicted_usage_by_day_and_model(tmp_path, monkeypatch):
    monkeypatch.setattr("qwen_ui_server.rpc_reducer.MAX_MESSAGES", 1)
    monkeypatch.setattr("qwen_ui_server.chat_settings.now_utc_iso", lambda: "2026-02-02T12:00:00.000Z")
    path = tmp_path / "ui_state.json"
    ctrl = AppController(base_dir=tmp_path, state_file=path)
    for model, day in (("openai/first", "2026-02-01"), ("openai/second", "2026-02-02")):
        with ctrl._lock:
            ctrl._append_message_unlocked({
                "role": "assistant", "usage_date": day, "usage_model": model,
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            })
    with ctrl._lock:
        ctrl._append_message_unlocked({"role": "user", "content": "latest"})
    assert ctrl.persist_state()

    legacy = AppController(base_dir=tmp_path, state_file=path)
    assert legacy.chat_settings.usage_report()["requests"] == 2
    migrated = AppController(base_dir=tmp_path, state_file=path.with_suffix(".sqlite3"))
    assert migrated.chat_settings.set_rates({"model": "openai/first", "input": 1, "output": 0})[0] == 200
    status, data = migrated.chat_settings.set_rates({"model": "openai/second", "input": 2, "output": 0})
    assert status == 200
    assert data["costs"] == {"daily": 0.0002, "monthly": 0.0003, "session": 0.0003}


def test_undated_legacy_and_missing_usage_are_qualified():
    rows = summarize([{"role": "assistant", "usage": {"prompt_tokens": 50, "completion_tokens": 70}},
                      {"role": "assistant"}, {"role": "user"}], {})
    data = report(rows, [], {"rates": {rows[0]["model"]: {"input": 1, "output": 1}}}, "2026-01-01")
    assert data["missing"] == 1 and data["incomplete"]
    assert data["costs"] == {"session": 0.00012, "daily": 0, "monthly": 0}


def test_damaged_evicted_counters_do_not_discard_valid_usage_or_alter_budget():
    valid = {"model": "openai/example", "day": "2026-02-01", "requests": 1, "missing": 0,
             "input": 1_000_000, "output": 0, "cached": 0, "cache_reports": 0}
    raw = [
        None, {**valid, "model": []}, {**valid, "day": None}, {**valid, "input": -100},
        {**valid, "requests": True}, {**valid, "extra": "discard"}, {"model": "old", "day": ""},
    ]
    rows = normalize_evicted_usage(raw)
    assert rows == [valid]
    settings = {"rates": {valid["model"]: {"input": 1, "output": 1}}, "daily": 1}
    usage = report(rows, [], settings, valid["day"])
    assert usage["costs"]["daily"] == 1 and usage["blocked"]


def test_partial_price_update_preserves_rate_until_both_prices_cleared(tmp_path):
    settings = AppController(base_dir=tmp_path, state_file=tmp_path / "chat.db").chat_settings
    model = settings.usage_report()["model"]
    status, saved = settings.set_rates({"model": model, "input": 1, "output": 2})
    assert status == 200 and saved["rate"]["output"] == 2
    for field in ("input", "output"):
        assert settings.set_rates({"model": model, field: 3})[0] == 400
        assert settings.usage_report()["rate"] == saved["rate"]
    status, cleared = settings.set_rates({"model": model, "input": None, "output": None})
    assert status == 200 and cleared["rate"] == {}


@pytest.mark.parametrize(("details", "expected_cached", "cost", "blocked"), [
    ({}, 50_000, 1.75, False),
    ({"cached_tokens": 0}, 0, 2.20, True),
    ({"cached_tokens": 100_000}, 100_000, 1.30, False),
])
def test_provider_usage_reaches_budget_with_top_level_cache_fallback(details, expected_cached, cost, blocked):
    from qwen_client.providers import _consume_openai_chunk, _finalize_openai_result, _init_openai_state

    state = _init_openai_state()
    chunk = {
        "choices": [{"message": {"content": "Answer"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 200_000, "completion_tokens": 10_000, "cached_tokens": 50_000,
                  "prompt_tokens_details": details},
    }
    _consume_openai_chunk(chunk, None, provider_label="test", api_key="", state=state, on_delta=None)
    message = _finalize_openai_result(state, provider_label="test", on_delta=None)
    message["usage_date"] = "2026-02-01"
    rows = summarize([message], {})
    rates = {rows[0]["model"]: {"input": 10, "output": 20, "cached": 1}}
    data = report(rows, [], {"rates": rates, "daily": 2}, "2026-02-01")
    assert data["costs"]["daily"] == cost
    assert data["cached"] == expected_cached and data["cache_reports"] == 1
    assert data["blocked"] is blocked


def test_usage_clamps_overreported_cached_tokens_and_falls_back():
    rows = summarize(
        [
            {
                "role": "assistant",
                "usage_date": "2026-02-01",
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 25,
                    "prompt_tokens_details": {"cached_tokens": 250},
                },
            },
            {
                "role": "assistant",
                "usage_date": "2026-02-01",
                "usage": {
                    "prompt_tokens": 200,
                    "completion_tokens": 10,
                    "prompt_tokens_details": {},
                    "cached_tokens": 50,
                },
            },
        ],
        {},
    )
    assert rows[0]["input"] == 300
    assert rows[0]["cached"] == 150
    assert rows[0]["cache_reports"] == 2
    data = report(
        rows,
        [],
        {"rates": {rows[0]["model"]: {"input": 10, "output": 20, "cached": 1}}},
        "2026-02-01",
    )
    assert data["costs"]["session"] == pytest.approx((150 * 10 + 150 * 1 + 35 * 20) / 1_000_000)

    # Direct defensive clamping in report() if caller passes synthetic cached > input
    synthetic = [{"model": "openai/gpt-4o-mini", "day": "2026-02-01", "requests": 1, "missing": 0,
                  "input": 100, "output": 0, "cached": 250, "cache_reports": 1}]
    capped = report(synthetic, [], {"rates": {"openai/gpt-4o-mini": {"input": 10, "output": 20, "cached": 2}}}, "2026-02-01")
    assert capped["costs"]["session"] == pytest.approx((100 * 2) / 1_000_000)
