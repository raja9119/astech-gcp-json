"""Minimal headless HTTP listener solely for Google OAuth2 /auth/callback.

No web UI, no static assets, no browser cookies, and no Firebase.
"""

from __future__ import annotations

import html
import json
import logging
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__
from .telegram_bot import TelegramBotService

logger = logging.getLogger("gcp_auto_key.oauth_callback")


class OAuthCallbackHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer serving only /auth/callback and /health."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        bot_service: TelegramBotService,
    ) -> None:
        self.bot_service = bot_service
        super().__init__(server_address, OAuthCallbackHandler)


def _render_result_page(title: str, message: str, bot_username: str = "") -> bytes:
    safe_title = html.escape(title)
    safe_msg = html.escape(message)
    tg_link_html = ""
    if bot_username:
        clean_user = html.escape(bot_username.lstrip("@"))
        tg_link_html = (
            f'<p><a href="https://t.me/{clean_user}">Return to @{clean_user} on Telegram</a></p>'
        )
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{safe_title}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:60px auto;padding:0 16px;line-height:1.5;}</style>"
        f"</head><body><h2>{safe_title}</h2><p>{safe_msg}</p>{tg_link_html}</body></html>"
    )
    return doc.encode("utf-8")


class OAuthCallbackHandler(BaseHTTPRequestHandler):
    """Handles only Google OAuth callback redirects and health checks."""

    server_version = "GCPTelegramBotCallback/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        path_only = self.path.split("?", 1)[0]
        status_arg = args[1] if len(args) > 1 else ""
        logger.info("%s %s %s", self.command, path_only, status_arg)

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            payload = json.dumps({"status": "ok", "version": __version__}).encode("utf-8")
            self._send(HTTPStatus.OK, "application/json; charset=utf-8", payload)
            return

        if parsed.path != "/auth/callback":
            self._send(
                HTTPStatus.NOT_FOUND,
                "text/plain; charset=utf-8",
                b"Not Found. Use the Telegram bot.",
            )
            return

        bot_service: TelegramBotService = self.server.bot_service  # type: ignore[attr-defined]
        query = urllib.parse.parse_qs(parsed.query)

        err = (query.get("error") or [""])[0].strip()
        if err:
            desc = (query.get("error_description") or [err])[0].strip()
            body = _render_result_page(
                "Google Authorization Cancelled",
                desc,
                bot_username=bot_service.bot_username,
            )
            self._send(HTTPStatus.BAD_REQUEST, "text/html; charset=utf-8", body)
            return

        code = (query.get("code") or [""])[0].strip()
        state = (query.get("state") or [""])[0].strip()
        ok, detail = bot_service.handle_oauth_callback(code, state)
        if not ok:
            body = _render_result_page(
                "Google Authorization Failed",
                detail,
                bot_username=bot_service.bot_username,
            )
            self._send(HTTPStatus.BAD_REQUEST, "text/html; charset=utf-8", body)
            return

        body = _render_result_page(
            "Google Authorized!",
            f"{detail}. Your JSON key is being generated and sent directly to your Telegram chat. You can close this tab.",
            bot_username=bot_service.bot_username,
        )
        self._send(HTTPStatus.OK, "text/html; charset=utf-8", body)
