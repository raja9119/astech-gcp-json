"""CLI entrypoint for launching the GCP Auto-Key local web server."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from app.server import create_server


def main() -> int:
    """Start the ProductionThreadingHTTPServer on HOST:PORT (default 127.0.0.1:8765)."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger = logging.getLogger("gcp_auto_key")

    port_raw = os.environ.get("PORT", "8765").strip()
    try:
        port = int(port_raw)
        if not (1 <= port <= 65535):
            raise ValueError("Port out of range")
    except ValueError:
        logger.error("Invalid PORT value: %r. Expected integer 1-65535.", port_raw)
        return 1

    host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
    base_dir = Path(__file__).resolve().parent
    server = create_server(host=host, port=port, base_dir=base_dir)

    logger.info("GCP Auto-Key server listening on http://%s:%d", host, port)
    logger.info("OAuth Redirect URI default: http://localhost:%d/auth/callback", port)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down GCP Auto-Key server...")
    finally:
        server.app_ctx.provision_manager.shutdown(wait=False)  # type: ignore[attr-defined]
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
