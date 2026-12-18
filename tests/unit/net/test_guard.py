"""Tests for the SSRF guard."""

from __future__ import annotations

import ipaddress

import pytest
from fakes import PUBLIC_IP, PUBLIC_IPV6

from nos_eye.models import Outcome
from nos_eye.net.errors import TargetRejectedError
from nos_eye.net.guard import is_public_ip, parse_target

NOT_PUBLIC = [
    "127.0.0.1",
    "127.10.0.1",
    "0.0.0.0",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",  # cloud metadata
    "100.100.100.200",  # cloud metadata in shared address space
    "168.63.129.16",  # Azure platform endpoint, publicly routable
    "192.0.0.192",  # cloud metadata in IETF protocol assignments
    "100.64.0.1",
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fc00::1",
    "fd00:ec2::254",  # cloud metadata, IPv6
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a9fe:a9fe",  # NAT64 form of 169.254.169.254
    "2002:a9fe:a9fe::1",  # 6to4 form of 169.254.169.254
    "ff02::1",
    "2001:db8::1",
    "192.88.99.1",  # deprecated 6to4 relay anycast
    "fec0::1",  # deprecated site-local
]


@pytest.mark.parametrize("address", NOT_PUBLIC)
def test_non_public_addresses_are_rejected(address: str) -> None:
    assert is_public_ip(ipaddress.ip_address(address)) is False


@pytest.mark.parametrize("address", [PUBLIC_IP, "8.8.8.8", PUBLIC_IPV6])
def test_public_addresses_are_allowed(address: str) -> None:
    assert is_public_ip(ipaddress.ip_address(address)) is True


def test_parse_target_normalizes_host_and_keeps_path_and_query() -> None:
    target = parse_target("HTTPS://API.Example.COM./v1/x?q=1#frag", frozenset({"api.example.com"}))

    assert target.url == "https://api.example.com/v1/x?q=1"
    assert target.host == "api.example.com"
    assert target.port == 443
    assert target.netloc == "api.example.com"
    assert target.ip is None


def test_parse_target_keeps_non_default_port() -> None:
    target = parse_target("http://api.example.com:8080/", frozenset({"api.example.com"}))

    assert target.url == "http://api.example.com:8080/"
    assert target.netloc == "api.example.com:8080"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
    ],
)
def test_private_ip_literal_is_rejected_even_if_listed(url: str) -> None:
    hosts = frozenset({"127.0.0.1", "169.254.169.254", "::1"})

    with pytest.raises(TargetRejectedError) as info:
        parse_target(url, hosts)

    assert info.value.outcome is Outcome.ERROR


@pytest.mark.parametrize(
    "url",
    [
        "ftp://api.example.com/",
        "file:///etc/passwd",
        "https://user:secret@api.example.com/",
        "https://api.example.com:99999/",
        "https:///nohost",
        "https://other.example.com/",
        "https://api.example.com.evil.example/",
    ],
)
def test_bad_or_unlisted_targets_are_rejected(url: str) -> None:
    with pytest.raises(TargetRejectedError):
        parse_target(url, frozenset({"api.example.com"}))
