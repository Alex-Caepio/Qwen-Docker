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

from qwen_common import normalize_caido_url, redact_secret, validate_base_url


def _resolve_ssl_verify() -> ssl.SSLContext | bool:
    """Honor SSL_CERT_FILE or /ca.crt while keeping trust_env=False."""
    for candidate in (os.getenv("SSL_CERT_FILE") or "", "/ca.crt"):
        path = candidate.strip()
        if path and Path(path).is_file():
            try:
                return ssl.create_default_context(cafile=path)
            except OSError:
                pass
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
        ("Проект", "{currentProject{project{__typename}}}"),
        ("История", "{requests(first:1){pageInfo{hasNextPage}}}"),
        (
            "Фильтр",
            "{requests(first:1,filter:{code:"
            + json.dumps('req.host.eq:"mcp-check.invalid"')
            + "}){pageInfo{hasNextPage}}}",
        ),
    ]

    all_ok = True
    verify = _resolve_ssl_verify()
    with httpx.Client(trust_env=False, timeout=15.0, verify=verify) as client:
        for label, query in queries:
            try:
                r = client.post(
                    f"{resolved_url}/graphql",
                    json={"query": query},
                    headers={"Authorization": f"Bearer {token}"},
                )
                if r.status_code != 200:
                    print(label, "HTTP", r.status_code)
                    all_ok = False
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
                        print(
                            label,
                            " ".join(
                                c
                                for c in codes
                                if re.fullmatch(r"[A-Z_0-9]{1,64}", c)
                            )
                            or "ошибка GraphQL без кода",
                        )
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
                safe_type = redact_secret(type(exc).__name__, token)
                print(label, safe_type)
                all_ok = False

    return 0 if all_ok else 1


def _default_auth_home() -> str:
    env_home = (os.getenv("CAIDO_AUTH_HOME") or "").strip()
    if env_home:
        return env_home
    if Path("/state/auth").exists():
        return "/state/auth"
    return str((Path(__file__).resolve().parent / ".auth").resolve())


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
