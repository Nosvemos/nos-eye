"""TCP connect probes for the port check on authorized targets.

A probe opens a TCP connection and closes it at once. Nothing is sent and
nothing is read, so no service is asked anything: the answer is only whether
the port accepted the connection.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Literal, Protocol

from nos_eye.net.dns import IPAddress

# open: the connection was accepted. closed: the host refused it.
# filtered: no answer within the time limit. unreachable: this machine has no
# route to the address (for example IPv6 on a network without it).
type PortState = Literal["open", "closed", "filtered", "unreachable"]

# Kept as a module attribute so the unit tests can replace it: they never connect.
_open = asyncio.open_connection


class PortProber(Protocol):
    async def probe(self, address: IPAddress, port: int, *, timeout: float) -> PortState:
        """Try one TCP connection and report how it ended."""
        ...


class TcpProber:
    """Probes through the operating system's TCP stack."""

    async def probe(self, address: IPAddress, port: int, *, timeout: float) -> PortState:
        try:
            async with asyncio.timeout(timeout):
                _, writer = await _open(str(address), port)
        except TimeoutError:
            return "filtered"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "unreachable"
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        return "open"
