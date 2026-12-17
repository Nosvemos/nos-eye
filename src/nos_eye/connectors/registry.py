"""The built-in connectors, by name."""

from __future__ import annotations

from nos_eye.connectors.base import Connector
from nos_eye.connectors.certspotter import CertSpotterConnector
from nos_eye.connectors.crtsh import CrtShConnector
from nos_eye.connectors.dns import DnsConnector
from nos_eye.connectors.email import EmailConnector
from nos_eye.connectors.github import GitHubConnector
from nos_eye.connectors.gravatar import GravatarConnector
from nos_eye.connectors.hibp import HibpConnector
from nos_eye.connectors.internetdb import InternetDbConnector
from nos_eye.connectors.rdap import RdapConnector
from nos_eye.connectors.wayback import WaybackConnector


def builtin_connectors() -> dict[str, Connector]:
    """Fresh connector instances; RDAP keeps its bootstrap data per scan."""
    connectors: list[Connector] = [
        DnsConnector(),
        CrtShConnector(),
        RdapConnector(),
        WaybackConnector(),
        CertSpotterConnector(),
        InternetDbConnector(),
        GitHubConnector(),
        EmailConnector(),
        GravatarConnector(),
        HibpConnector(),
    ]
    return {connector.meta.name: connector for connector in connectors}
