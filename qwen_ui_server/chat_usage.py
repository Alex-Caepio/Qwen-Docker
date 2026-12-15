"""Summarize provider-reported token counts. Prices are user estimates in USD per million."""

from __future__ import annotations

import math
from decimal import Decimal

from .constants import normalize_provider, resolve_model


def model_key(flags: dict) -> str:
    provider = normalize_provider(flags.get("provider"))
    return provider + "/" + resolve_model(provider, str(flags.get("model") or ""))


def _count(value: object) -> int | None:
    if type(value) is int and 0 <= value <= 10**12:
        return value
    return None


def summarize(messages: list[dict], flags: dict) -> list[dict]:
    groups: dict[tuple[str, str], dict] = {}
    default_model = model_key(flags)
    for msg in messages:
        if msg.get("role") != "assistant" or msg.get("streaming") or msg.get("step_limit") or msg.get("copied"):
            continue
        model = str(msg.get("usage_model") or default_model)
        day = str(msg.get("usage_date") or "")
        row = groups.setdefault((model, day), dict(
            model=model, day=day, requests=0, missing=0, input=0, output=0, cached=0, cache_reports=0,
        ))
        usage = msg.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        inp = _count(usage.get("prompt_tokens"))
        out = _count(usage.get("completion_tokens"))
        if inp is None or out is None:
            row["missing"] += 1
            continue
        row["requests"] += 1
        row["input"] += inp
        row["output"] += out
        details = usage.get("prompt_tokens_details")
        raw_cached = (
            details.get("cached_tokens")
            if isinstance(details, dict) and "cached_tokens" in details
            else usage.get("cached_tokens")
        )
        cached = _count(raw_cached)
        if cached is not None:
            row["cached"] += min(cached, inp)
            row["cache_reports"] += 1
    return list(groups.values())


def validate_rates(data: dict) -> dict:
    settings = {}
    for key in ("input", "output", "cached", "daily", "monthly"):
        val = data.get(key)
        if val is not None and (type(val) not in (int, float) or not 0 <= val <= 10**6 or not math.isfinite(val)):
            raise ValueError("Укажите сумму от 0 до 1 000 000 USD или оставьте поле пустым.")
        settings[key] = val
    if (settings["input"] is None) != (settings["output"] is None):
        raise ValueError("Для расчёта стоимости задайте обе цены за вход и выход.")
    return settings


def report(current: list[dict], others: list[dict], settings: dict, today: str) -> dict:
    totals = {key: sum(row[key] for row in current)
              for key in ("input", "output", "cached", "requests", "missing", "cache_reports")}
    balances = {"session": Decimal(0), "daily": Decimal(0), "monthly": Decimal(0)}
    by_model: dict[str, dict] = {}
    incomplete = False
    for active, groups in ((True, current), (False, others)):
        for row in groups:
            key = row["model"]
            stats = by_model.setdefault(key, {"tokens": 0, "cost": Decimal(0), "unknown": False})
            stats["tokens"] += row["input"] + row["output"]
            rate = settings.get("rates", {}).get(key)
            if not rate or row["missing"] or not row["day"]:
                incomplete = True
                stats["unknown"] = True
            if not rate:
                continue
            cached = min(row["cached"], row["input"])
            cached_rate = rate["cached"] if rate.get("cached") is not None else rate["input"]
            cost = (Decimal(str(rate["input"])) * max(0, row["input"] - cached)
                    + Decimal(str(cached_rate)) * cached
                    + Decimal(str(rate["output"])) * row["output"]) / 1_000_000
            stats["cost"] += cost
            if active:
                balances["session"] += cost
            if row["day"] == today:
                balances["daily"] += cost
            if row["day"][:7] == today[:7]:
                balances["monthly"] += cost
    for stats in by_model.values():
        stats["cost"] = float(stats["cost"])
    warnings, blocked = [], False
    for key, label in (("daily", "дневного"), ("monthly", "месячного")):
        limit = settings.get(key)
        if limit and balances[key] >= Decimal(str(limit)) * Decimal("0.8"):
            reached = balances[key] >= Decimal(str(limit))
            blocked |= reached
            warnings.append(f"Израсходовано ≥{'100' if reached else '80'}% {label} бюджета.")
    return dict(**totals, costs={k: float(v) for k, v in balances.items()}, incomplete=incomplete,
                models=by_model, warnings=warnings, blocked=blocked)
