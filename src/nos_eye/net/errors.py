"""Errors raised by the network gateway. Each one maps to a source outcome."""

from __future__ import annotations

from typing import ClassVar

from nos_eye.models import Outcome


class GatewayError(Exception):
    """A source call that ended without a usable response.

    Messages name the host only. They never contain a URL, a query, or a key.
    """

    outcome: ClassVar[Outcome] = Outcome.ERROR

    def __init__(self, message: str, *, host: str | None = None, status: int | None = None) -> None:
        super().__init__(message)
        self.host = host
        self.status = status


class TargetRejectedError(GatewayError):
    """The URL, host, or address is not allowed for this source."""


class BlockedError(GatewayError):
    """The source kept refusing the request (429 or 503) after the retries."""

    outcome: ClassVar[Outcome] = Outcome.BLOCKED


class RequestTimeoutError(GatewayError):
    """The request did not finish within the source's time limit."""


class ConnectionFailedError(GatewayError):
    """The connection could not be made or broke off."""


class ResponseTooLargeError(GatewayError):
    """The response body is larger than the source's size limit."""


class TooManyRedirectsError(GatewayError):
    """The source redirected more often than the gateway follows."""


class MalformedResponseError(GatewayError):
    """The response body could not be parsed."""


class UnexpectedStatusError(GatewayError):
    """The source answered with a status code the connector cannot interpret."""


class RateLimitedError(GatewayError):
    """The source's rate limit leaves no room for the request soon, so it was not sent."""

    outcome: ClassVar[Outcome] = Outcome.SKIPPED


class BudgetExhaustedError(GatewayError):
    """The scan's request budget is used up, so the request was not sent."""

    outcome: ClassVar[Outcome] = Outcome.SKIPPED
