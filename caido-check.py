"""Diagnostic tool for verifying local/configured Caido GraphQL access."""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
from pathlib import Path
import httpx

from qwen_common import (
    default_auth_home as _common_default_auth_home,
    normalize_caido_url,
    redact_secret,
    validate_base_url,
)


def _resolve_ssl_verify() -> ssl.SSLContext | bool:
    """Honor SSL_CERT_FILE or /ca.crt while keeping trust_env=False."""
    env_cert = (os.getenv("SSL_CERT_FILE") or "").strip()
    if env_cert:
        if not Path(env_cert).is_file():
            raise OSError(f"SSL_CERT_FILE не найден: {env_cert}")
        return ssl.create_default_context(cafile=env_cert)
    fallback = Path("/ca.crt")
    if fallback.exists() or fallback.is_symlink():
        if not fallback.is_file():
            raise OSError(f"Сертификат /ca.crt не является обычным файлом: {fallback}")
        return ssl.create_default_context(cafile=str(fallback))
    return True


def diagnose(home: str | Path, url: str | None = None) -> int:
    """Run Caido GraphQL diagnostics and return 0 on success, non-zero on failure."""
    resolved_url = normalize_caido_url(url)
    if not validate_base_url(resolved_url):
        print("Некорректный CAIDO_URL (ожидается http:// или https://).")
        return 2

    token_path = Path(home) / ".caido-mcp" / "token.json"
    try:
        raw_token = token_path.read_text(encoding="utf-8")
        token_obj = json.loads(raw_token)
    except (OSError, ValueError):
        print("Токен недоступен. Проверьте том qwen-state и вход --caido-login.")
        return 1

    if not isinstance(token_obj, dict):
        print("Токен недоступен: token.json должен содержать JSON-объект.")
        return 1
    token = token_obj.get("accessToken")
    if not isinstance(token, str) or not token.strip():
        print("Токен недоступен: отсутствует accessToken в token.json.")
        return 1
    token = token.strip()

    queries = [
        ("Проект", "{currentProject{project{__typename}}}", None),
        ("История", "{requests(first:1){pageInfo{hasNextPage}}}", None),
        (
            "Фильтр",
            "query($filter: HTTPQLInput){requests(first:1,filter:$filter){pageInfo{hasNextPage}}}",
            {"filter": {"code": 'req.host.eq:"mcp-check.invalid"'}},
        ),
    ]

    all_ok = True
    try:
        verify = _resolve_ssl_verify()
    except (OSError, ssl.SSLError, ValueError) as exc:
        print("TLS", redact_secret(f"{type(exc).__name__}: {exc}", token))
        return 1

    with httpx.Client(trust_env=False, timeout=15.0, verify=verify) as client:
        for label, query, variables in queries:
            try:
                payload: dict[str, object] = {"query": query}
                if variables is not None:
                    payload["variables"] = variables
                r = client.post(
                    f"{resolved_url}/graphql",
                    json=payload,
                    headers={"Authorization": f"Bearer {token}"},
                )
                if r.status_code != 200:
                    print(label, "HTTP", r.status_code)
                    all_ok = False
                    if label == "Проект" and r.status_code in (401, 403):
                        break
                    continue

                try:
                    obj = r.json()
                except ValueError:
                    print(label, "некорректный JSON в ответе")
                    all_ok = False
                    continue

                if not isinstance(obj, dict):
                    print(label, "некорректный формат ответа")
                    all_ok = False
                    continue

                errors = obj.get("errors")
                if isinstance(errors, list) and errors:
                    all_ok = False
                    for err in errors:
                        if not isinstance(err, dict):
                            print(label, "ошибка GraphQL")
                            continue
                        ext = err.get("extensions")
                        info = ext.get("CAIDO") if isinstance(ext, dict) else None
                        info = info if isinstance(info, dict) else {}
                        codes = [str(info.get(k) or "") for k in ("code", "reason")]
                        code_parts = [
                            c for c in codes if re.fullmatch(r"[A-Z_0-9]{1,64}", c)
                        ]
                        if not code_parts and isinstance(ext, dict):
                            top_code = str(ext.get("code") or "")
                            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", top_code):
                                code_parts.append(top_code)
                        if code_parts:
                            print(label, " ".join(code_parts))
                        else:
                            raw_msg = err.get("message")
                            if isinstance(raw_msg, str) and raw_msg.strip():
                                safe_msg = " ".join(
                                    redact_secret(raw_msg, token).split()
                                )[:200]
                                print(label, f"ошибка GraphQL: {safe_msg}")
                            else:
                                print(label, "ошибка GraphQL без кода")
                    continue

                data = obj.get("data")
                if not isinstance(data, dict):
                    print(label, "пустой ответ")
                    all_ok = False
                    continue

                if label == "Проект":
                    cur_project = data.get("currentProject")
                    project = (
                        cur_project.get("project")
                        if isinstance(cur_project, dict)
                        else None
                    )
                    if not project:
                        print("Проект не выбран. Откройте тестовый проект в Caido.")
                        all_ok = False
                        continue

                print(label, "OK")
            except Exception as exc:
                safe_detail = redact_secret(f"{type(exc).__name__}: {exc}", token)
                print(label, safe_detail)
                all_ok = False

    return 0 if all_ok else 1


def _default_auth_home() -> str:
    return _common_default_auth_home(app_dir=Path(__file__).resolve().parent)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Проверка доступа к Caido GraphQL")
    parser.add_argument(
        "--url",
        default=None,
        help="URL Caido (по умолчанию CAIDO_URL или http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--home",
        default=None,
        help="Каталог с .caido-mcp/token.json (по умолчанию /state/auth или .auth)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    home = args.home if args.home is not None else _default_auth_home()
    return diagnose(home, args.url)


if __name__ == "__main__":
    sys.exit(main())
