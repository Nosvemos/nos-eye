"""The built-in connectors, by name."""

from __future__ import annotations

from nos_eye.connectors.active import ACTIVE_CONNECTORS
from nos_eye.connectors.asn import AsnConnector
from nos_eye.connectors.base import Connector
from nos_eye.connectors.certspotter import CertSpotterConnector
from nos_eye.connectors.commoncrawl import CommonCrawlConnector
from nos_eye.connectors.crtsh import CrtShConnector
from nos_eye.connectors.dns import DnsConnector
from nos_eye.connectors.dnsextra import DnsExtraConnector
from nos_eye.connectors.email import EmailConnector
from nos_eye.connectors.github import GitHubConnector
from nos_eye.connectors.gitlab import GitLabConnector
from nos_eye.connectors.gravatar import GravatarConnector
from nos_eye.connectors.hackernews import HackerNewsConnector
from nos_eye.connectors.hibp import HibpConnector
from nos_eye.connectors.hibpcatalog import HibpCatalogConnector
from nos_eye.connectors.hibpdomain import (
    HibpDomainConnector,
    HibpStealerConnector,
    HibpStealerCustomersConnector,
)
from nos_eye.connectors.hibpemail import HibpPastesConnector, HibpStealerEmailConnector
from nos_eye.connectors.infra import INFRA_CONNECTORS
from nos_eye.connectors.internetdb import InternetDbConnector
from nos_eye.connectors.lookalike import LookalikeConnector
from nos_eye.connectors.npm import NpmConnector
from nos_eye.connectors.openpgp import OpenPgpConnector
from nos_eye.connectors.profiles import PROFILE_API_CONNECTORS
from nos_eye.connectors.ptr import PtrConnector
from nos_eye.connectors.rdap import RdapConnector
from nos_eye.connectors.reputation import REPUTATION_CONNECTORS
from nos_eye.connectors.rubygems import RubyGemsConnector
from nos_eye.connectors.threatintel import THREAT_INTEL_CONNECTORS
from nos_eye.connectors.vuln import VULN_CONNECTORS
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
        AsnConnector(),
        DnsExtraConnector(),
        CommonCrawlConnector(),
        GitLabConnector(),
        HackerNewsConnector(),
        OpenPgpConnector(),
        HibpCatalogConnector(),
        HibpDomainConnector(),
        HibpStealerConnector(),
        HibpStealerCustomersConnector(),
        HibpPastesConnector(),
        HibpStealerEmailConnector(),
        PtrConnector(),
        LookalikeConnector(),
        NpmConnector(),
        RubyGemsConnector(),
        *(cls() for cls in PROFILE_API_CONNECTORS),
        *(cls() for cls in INFRA_CONNECTORS),
        *(cls() for cls in REPUTATION_CONNECTORS),
        *(cls() for cls in THREAT_INTEL_CONNECTORS),
        *(cls() for cls in ACTIVE_CONNECTORS),
        *(cls() for cls in VULN_CONNECTORS),
    ]
    return {connector.meta.name: connector for connector in connectors}
