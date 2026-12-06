"""Shared redirect-blocking urllib opener and API-key transport guards."""

from __future__ import annotations

import urllib.error
import urllib.request

from qwen_common import is_loopback_host, should_send_api_key  # noqa: F401


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that disables HTTP 30x following cleanly."""

    def __init__(self, *, raise_on_redirect: bool = True) -> None:
        self._raise_on_redirect = raise_on_redirect

    def _block(self, req, fp, code, headers):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked",
            headers,
            None,
        )

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self._raise_on_redirect:
            return None
        self._block(req, fp, code, headers)

    def http_error_301(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_301(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_302(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_302(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_303(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_303(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_307(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_307(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)

    def http_error_308(self, req, fp, code, msg, headers):
        if not self._raise_on_redirect:
            return super().http_error_308(req, fp, code, msg, headers)
        self._block(req, fp, code, headers)


def build_safe_opener(
    *extra_handlers: urllib.request.BaseHandler,
    raise_on_redirect: bool = True,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener with proxy disabled and HTTP redirects blocked."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(raise_on_redirect=raise_on_redirect),
        *extra_handlers,
    )
