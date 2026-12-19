"""Shared test setup."""

from __future__ import annotations

import asyncio.proactor_events
import asyncio.selector_events
import ipaddress
import socket
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import typer.rich_utils

import nos_eye.net.tcp
from nos_eye.connectors.reputation import SpamhausDropConnector


class RealNetworkAccessError(RuntimeError):
    """Raised when a unit test tries to reach the network."""


def _is_loopback(host: object) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="replace")
    if not isinstance(host, str):
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _check_address(address: object) -> None:
    # Unix socket paths are local; only (host, port, ...) tuples can leave the machine.
    if isinstance(address, tuple) and address and not _is_loopback(address[0]):
        raise RealNetworkAccessError(f"Unit tests must not connect to {address[0]!r}.")


@pytest.fixture(autouse=True)
def _refused_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every TCP probe of the port check is refused, so no scan test opens a connection."""

    async def refuse(host: str, port: int) -> Any:
        raise ConnectionRefusedError(f"{host}:{port}")

    monkeypatch.setattr(nos_eye.net.tcp, "_open", refuse)


@pytest.fixture(autouse=True)
def _no_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any unit test that resolves a name or connects outside loopback.

    Loopback stays open because asyncio uses it internally on Windows.
    Tests marked `live` are exempt.
    """
    if request.node.get_closest_marker("live") is not None:
        return

    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and not _is_loopback(host):
            raise RealNetworkAccessError(f"Unit tests must not resolve {host!r}.")
        return real_getaddrinfo(host, *args, **kwargs)

    def guard(method: Callable[..., Any]) -> Callable[..., Any]:
        def guarded(sock: socket.socket, address: Any, *args: Any) -> Any:
            _check_address(address)
            return method(sock, address, *args)

        return guarded

    def guard_sendto(method: Callable[..., Any]) -> Callable[..., Any]:
        def guarded(sock: socket.socket, data: Any, *args: Any) -> Any:
            _check_address(args[-1])
            return method(sock, data, *args)

        return guarded

    def guard_async(method: Callable[..., Any]) -> Callable[..., Any]:
        async def guarded(loop: Any, sock: socket.socket, address: Any) -> Any:
            _check_address(address)
            return await method(loop, sock, address)

        return guarded

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", guard(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", guard(socket.socket.connect_ex))
    monkeypatch.setattr(socket.socket, "sendto", guard_sendto(socket.socket.sendto))
    for loop_class in (
        asyncio.selector_events.BaseSelectorEventLoop,
        asyncio.proactor_events.BaseProactorEventLoop,
    ):
        monkeypatch.setattr(loop_class, "sock_connect", guard_async(loop_class.sock_connect))


@pytest.fixture(autouse=True)
def _plain_cli_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI output without terminal colours, as on a developer machine.

    Typer forces a colour terminal when GITHUB_ACTIONS, FORCE_COLOR, or PY_COLORS
    is set, and the escape codes split option names such as `--version`.
    """
    for name in ("GITHUB_ACTIONS", "FORCE_COLOR", "PY_COLORS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(typer.rich_utils, "FORCE_TERMINAL", None)


@pytest.fixture(autouse=True)
def _isolated_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a test read or write the real per-user database."""
    monkeypatch.setenv("NOS_EYE_DB", str(tmp_path / "default.db"))


@pytest.fixture(autouse=True)
def _no_env_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a test read API keys from a developer's own `.env` file."""
    monkeypatch.setenv("NOS_EYE_ENV_FILE", "")


@pytest.fixture(autouse=True)
def _forget_drop_lists() -> Iterator[None]:
    """The Spamhaus DROP files are kept per process; no test sees another test's file."""
    SpamhausDropConnector.forget()
    yield
    SpamhausDropConnector.forget()
