"""Lightweight logging helper.

Centralizes logger configuration so CLI / API / library callers see consistent
formatting. Falls back to a no-op handler if the application supplies its own.
"""
from __future__ import annotations

import logging
import os
import sys
from logging import Logger

_LEVEL = os.environ.get("EFMF_LOG_LEVEL", "INFO").upper()
_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"

_configured = False


def _configure_once() -> None:
    global _configured
    if _configured:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(_FORMAT))
    root = logging.getLogger("efmf")
    root.setLevel(_LEVEL)
    root.addHandler(handler)
    root.propagate = False
    _configured = True


def get_logger(name: str = "efmf") -> Logger:
    _configure_once()
    if name == "efmf":
        return logging.getLogger("efmf")
    return logging.getLogger(f"efmf.{name}")
