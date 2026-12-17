"""Tests for secret redaction in text and log records."""

from __future__ import annotations

import logging

import pytest

from nos_eye.net.redact import REDACTED, SecretRegistry, redact, register_secret


def test_registry_replaces_plain_and_encoded_forms() -> None:
    registry = SecretRegistry()
    registry.add("a b/c+d")

    text = "raw=a b/c+d quoted=a%20b%2Fc%2Bd plus=a+b%2Fc%2Bd"

    assert registry.redact(text) == f"raw={REDACTED} quoted={REDACTED} plus={REDACTED}"


def test_empty_secret_is_ignored() -> None:
    registry = SecretRegistry()
    registry.add("")

    assert registry.redact("nothing to hide") == "nothing to hide"


def test_registered_secret_is_removed_from_any_log_record(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "nk_test_redact_9a8b7c6d5e4f"
    register_secret(secret)
    caplog.set_level(logging.INFO)

    logging.getLogger("some.third.party").info("url=%s", f"https://x.example/?k={secret}")

    assert secret not in caplog.text
    assert REDACTED in caplog.records[-1].getMessage()
    assert redact(f"k={secret}") == f"k={REDACTED}"
