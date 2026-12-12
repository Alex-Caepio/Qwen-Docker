from qwen_ui_server import AppController
from qwen_ui_server.chat_usage import report, summarize
from qwen_ui_server.constants import now_utc_iso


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
    assert ctrl.chat_settings.set_rates({**rates, "model": "other"})[0] == 409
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


def test_undated_legacy_and_missing_usage_are_qualified():
    rows = summarize([{"role": "assistant", "usage": {"prompt_tokens": 50, "completion_tokens": 70}},
                      {"role": "assistant"}, {"role": "user"}], {})
    data = report(rows, [], {"rates": {rows[0]["model"]: {"input": 1, "output": 1}}}, "2026-01-01")
    assert data["missing"] == 1 and data["incomplete"]
    assert data["costs"] == {"session": 0.00012, "daily": 0, "monthly": 0}
