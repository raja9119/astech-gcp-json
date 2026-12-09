"""WSGI entrypoint for Gunicorn multi-worker production deployment."""

from __future__ import annotations

import logging
import os
import urllib.parse
from collections.abc import Callable, Iterable
from http import HTTPStatus
from pathlib import Path
from typing import Any

from app.rate_limiter import extract_client_ip
from app.server import MAX_JSON_BODY_BYTES, AppRouter, create_app_context

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

_BASE_DIR = Path(__file__).resolve().parent
_PORT = int(os.environ.get("PORT", "8765") or "8765")
_CTX = create_app_context(base_dir=_BASE_DIR, port=_PORT)
_ROUTER = AppRouter(_CTX)


def _extract_wsgi_headers(environ: dict[str, Any]) -> dict[str, str]:
    """Extract HTTP headers from a PEP 3333 WSGI environ dictionary."""
    headers: dict[str, str] = {}
    for key, val in environ.items():
        if key.startswith("HTTP_"):
            hdr_name = key[5:].replace("_", "-").title()
            headers[hdr_name] = str(val)
    if environ.get("CONTENT_TYPE"):
        headers["Content-Type"] = str(environ["CONTENT_TYPE"])
    if environ.get("CONTENT_LENGTH"):
        headers["Content-Length"] = str(environ["CONTENT_LENGTH"])
    return headers


def application(
    environ: dict[str, Any],
    start_response: Callable[[str, list[tuple[str, str]]], Any],
) -> Iterable[bytes]:
    """PEP 3333 WSGI application callable."""
    method = str(environ.get("REQUEST_METHOD", "GET")).upper()
    path = str(environ.get("PATH_INFO", "/")) or "/"
    query = urllib.parse.parse_qs(str(environ.get("QUERY_STRING", "")))
    headers = _extract_wsgi_headers(environ)
    scheme = str(environ.get("wsgi.url_scheme", "http"))
    remote_addr = str(environ.get("REMOTE_ADDR", "127.0.0.1"))
    client_ip = extract_client_ip(headers, remote_addr)

    body = b""
    if method == "POST":
        raw_len = str(environ.get("CONTENT_LENGTH") or "").strip()
        if raw_len:
            try:
                length = int(raw_len)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_JSON_BODY_BYTES:
                err_body = b'{"error": "Invalid or oversized Content-Length."}'
                start_response(
                    "413 Request Entity Too Large",
                    [
                        ("Content-Type", "application/json; charset=utf-8"),
                        ("Content-Length", str(len(err_body))),
                    ],
                )
                return [err_body]
            if length > 0:
                wsgi_input = environ.get("wsgi.input")
                if wsgi_input is not None:
                    body = wsgi_input.read(length)

    status_code, resp_headers, resp_body = _ROUTER.handle(
        method=method,
        path=path,
        query=query,
        headers=headers,
        body=body,
        client_ip=client_ip,
        scheme=scheme,
    )

    try:
        phrase = HTTPStatus(status_code).phrase
    except ValueError:
        phrase = "OK"
    start_response(f"{status_code} {phrase}", resp_headers)
    if method == "HEAD":
        return [b""]
    return [resp_body]
