"""Keeps secrets such as API keys out of logs and stored text."""

from __future__ import annotations

import logging
import threading
from typing import Any
from urllib.parse import quote, quote_plus

REDACTED = "[REDACTED]"


class SecretRegistry:
    """A set of secret values, matched in plain and URL-encoded form."""

    def __init__(self) -> None:
        self._values: frozenset[str] = frozenset()
        self._lock = threading.Lock()

    def add(self, secret: str) -> None:
        if not secret:
            return
        variants = {secret, quote(secret), quote(secret, safe=""), quote_plus(secret, safe="")}
        with self._lock:
            self._values = self._values | variants

    def redact(self, text: str) -> str:
        # Longest first, so a secret that contains another is replaced whole.
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, REDACTED)
        return text

    def __bool__(self) -> bool:
        return bool(self._values)


SECRETS = SecretRegistry()
_install_lock = threading.Lock()
_installed = False


def redact(text: str) -> str:
    """Replace every registered secret in `text`."""
    return SECRETS.redact(text)


def register_secret(secret: str) -> None:
    """Register a secret and make sure no log record in this process shows it.

    Log records are redacted when they are created, so this covers the logs of
    third-party libraries such as httpx, which log request URLs.
    """
    SECRETS.add(secret)
    _install_log_redaction()


def _install_log_redaction() -> None:
    global _installed
    with _install_lock:
        if _installed:
            return
        previous = logging.getLogRecordFactory()

        def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = previous(*args, **kwargs)
            _redact_record(record)
            return record

        logging.setLogRecordFactory(factory)
        _installed = True


def _redact_record(record: logging.LogRecord) -> None:
    if not SECRETS:
        return
    try:
        message = record.getMessage()
    except Exception:
        # A broken format string; logging reports it when the record is handled.
        return
    cleaned = SECRETS.redact(message)
    if cleaned != message:
        record.msg = cleaned
        record.args = None
