"""The test suite itself must fail when a unit test opens a real connection."""

from __future__ import annotations

import asyncio
import socket

import httpx
import pytest

NO_NETWORK = "must not"


def test_resolving_a_name_fails() -> None:
    with pytest.raises(RuntimeError, match=NO_NETWORK):
        socket.getaddrinfo("example.com", 443)


def test_connecting_to_a_public_address_fails() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
        pytest.raises(RuntimeError, match=NO_NETWORK),
    ):
        sock.connect(("192.0.2.1", 80))


def test_sending_a_datagram_fails() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
        pytest.raises(RuntimeError, match=NO_NETWORK),
    ):
        sock.sendto(b"x", ("192.0.2.53", 53))


def test_async_connection_fails() -> None:
    with pytest.raises(RuntimeError, match=NO_NETWORK):
        asyncio.run(asyncio.open_connection("192.0.2.1", 80))


def test_httpx_request_fails() -> None:
    with pytest.raises(RuntimeError, match=NO_NETWORK):
        httpx.get("https://example.com/")


def test_loopback_still_works() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        with socket.create_connection(server.getsockname(), timeout=5):
            pass
