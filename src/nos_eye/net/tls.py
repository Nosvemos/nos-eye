"""TLS handshakes for the TLS check on authorized targets.

A probe completes one TLS handshake and closes the connection. No HTTP request
is sent and nothing is read after the handshake.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import warnings
from dataclasses import dataclass
from typing import Literal, Protocol

from nos_eye.net.dns import IPAddress

type TlsVersion = Literal["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
TLS_VERSIONS: tuple[TlsVersion, ...] = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")

# accepted: the handshake completed. untrusted: the server spoke TLS, but its
# certificate failed verification. refused: the server ended the handshake.
# closed: the port refused the connection. no_answer: nothing within the time
# limit. unreachable: this machine has no route to the address.
type TlsState = Literal["accepted", "untrusted", "refused", "closed", "no_answer", "unreachable"]

_PROTOCOLS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# Kept as a module attribute so the unit tests can replace it: they never connect.
_open = asyncio.open_connection


@dataclass(frozen=True)
class TlsAnswer:
    """How one handshake ended.

    `certificate` is the verified peer certificate as `ssl.getpeercert()` gives
    it; it is None when the handshake did not verify the certificate.
    """

    state: TlsState
    version: str | None = None
    certificate: dict[str, object] | None = None
    verify_error: str | None = None


class TlsProber(Protocol):
    async def handshake(
        self,
        address: IPAddress,
        port: int,
        *,
        server_name: str,
        version: TlsVersion | None,
        verify: bool,
        timeout: float,
    ) -> TlsAnswer:
        """Complete one TLS handshake, limited to `version` if one is given."""
        ...


def _context(version: TlsVersion | None, verify: bool) -> ssl.SSLContext:
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if version is not None:
        with warnings.catch_warnings():
            # Offering TLS 1.0 and 1.1 is the point of the check, so the
            # deprecation warning for them is expected.
            warnings.simplefilter("ignore", DeprecationWarning)
            if version in ("TLSv1.0", "TLSv1.1"):
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
            context.minimum_version = _PROTOCOLS[version]
            context.maximum_version = _PROTOCOLS[version]
    return context


class SslTlsProber:
    """Handshakes through Python's `ssl` module."""

    async def handshake(
        self,
        address: IPAddress,
        port: int,
        *,
        server_name: str,
        version: TlsVersion | None,
        verify: bool,
        timeout: float,
    ) -> TlsAnswer:
        context = _context(version, verify)
        try:
            async with asyncio.timeout(timeout):
                _, writer = await _open(
                    str(address), port, ssl=context, server_hostname=server_name
                )
        except TimeoutError:
            return TlsAnswer("no_answer")
        except ssl.SSLCertVerificationError as error:
            return TlsAnswer(
                "untrusted", verify_error=getattr(error, "verify_message", None) or str(error)
            )
        except ssl.SSLError:
            return TlsAnswer("refused")
        except ConnectionRefusedError:
            return TlsAnswer("closed")
        except (ConnectionResetError, ConnectionAbortedError):
            # Many servers drop the connection instead of sending an alert when
            # they do not support the offered version.
            return TlsAnswer("refused")
        except OSError:
            return TlsAnswer("unreachable")
        tls = writer.get_extra_info("ssl_object")
        negotiated = tls.version() if isinstance(tls, ssl.SSLObject) else None
        certificate = tls.getpeercert() if verify and isinstance(tls, ssl.SSLObject) else None
        writer.close()
        with contextlib.suppress(OSError, ssl.SSLError):
            await writer.wait_closed()
        return TlsAnswer(
            "accepted", version=negotiated, certificate=dict(certificate) if certificate else None
        )
