"""ASGI entrypoint for issuer-simulator."""

from __future__ import annotations

import logging

from app.api import create_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)sZ %(levelname)s %(name)s %(message)s",
)

app = create_app()
