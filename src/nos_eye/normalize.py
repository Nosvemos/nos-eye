"""Turn the different spellings of an entity into one canonical value.

Two values that name the same thing must normalize to the same string, so the
store keeps one entity row for them (see section 5 of docs/PLAN.md).

Rules by entity type:

- domain, host: UTS 46 mapping (case folding, full-width forms, ideographic
  full stops), IDNA 2008 A-labels, one trailing dot removed. Underscores are
  allowed because DNS names such as ``_dmarc`` use them. Wildcards and IP
  addresses are rejected.
- ip: the compressed form from ``ipaddress``. Brackets are removed and an
  IPv4-mapped IPv6 address becomes the IPv4 address. Zone IDs are rejected.
- email: the domain is normalized as above and the local part is lowercased,
  because the sources this tool uses (HIBP, Gravatar) treat it that way.
- username: a leading ``@`` is removed and the result is lowercased.
- asn: ``AS`` followed by the number.
- certificate: the SHA-256 fingerprint as 64 lowercase hex digits.
- organization: whitespace collapsed, lowercased.
- url, account: ``http`` and ``https`` only; scheme and host normalized,
  default port and fragment removed, path and query kept as they are.
  Credentials in the URL are rejected so they are never stored.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Callable
from urllib.parse import urlsplit, urlunsplit

import idna

from nos_eye.models import EntityType

MAX_DOMAIN_LENGTH = 253
MAX_EMAIL_LOCAL_LENGTH = 64
MAX_USERNAME_LENGTH = 256

# Bidirectional marks, overrides and isolates, and the Unicode line and paragraph
# separators, can make terminal text look different from what it is, so they are
# treated like control characters.
_BIDI_CONTROLS = frozenset(
    chr(code)
    for code in (
        0x061C,
        0x200E,
        0x200F,
        0x2028,
        0x2029,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    )
)
# Control characters that separate words or lines.
_BREAKS = frozenset("\t\n\r\v\f\x85\u2028\u2029")

_ASCII_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class NormalizationError(ValueError):
    """Raised when a value is not a valid entity of the requested type."""


def is_control_character(char: str) -> bool:
    return unicodedata.category(char) == "Cc" or char in _BIDI_CONTROLS


def has_control_characters(text: str) -> bool:
    return any(is_control_character(char) for char in text)


def strip_control_characters(text: str) -> str:
    """Text that is safe to show. A tab or line break becomes a space, so the words
    on either side of it do not run together; other control characters are removed."""
    return "".join(
        " " if char in _BREAKS else char
        for char in text
        if char in _BREAKS or not is_control_character(char)
    )


def _reject_control_characters(text: str) -> None:
    if has_control_characters(text):
        raise NormalizationError("value contains control characters")


def _is_ip_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _normalize_ascii_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            canonical = idna.alabel(idna.ulabel(label)).decode("ascii")
        except (idna.IDNAError, UnicodeError) as exc:
            raise NormalizationError(f"invalid IDN label: {label}") from exc
        if canonical != label:
            raise NormalizationError(f"invalid IDN label: {label}")
        return label
    if not _ASCII_LABEL.match(label):
        raise NormalizationError(f"invalid domain label: {label}")
    return label


def normalize_domain(value: str) -> str:
    text = value.strip()
    _reject_control_characters(text)
    if not text:
        raise NormalizationError("domain is empty")
    try:
        mapped = idna.uts46_remap(text, std3_rules=False, transitional=False)
    except (idna.IDNAError, UnicodeError) as exc:
        raise NormalizationError(f"invalid domain: {exc}") from exc
    if mapped.endswith("."):
        mapped = mapped[:-1]
    if not mapped:
        raise NormalizationError("domain is empty")
    if _is_ip_address(mapped):
        raise NormalizationError("an IP address is not a domain")

    labels: list[str] = []
    for label in mapped.split("."):
        if not label:
            raise NormalizationError("domain has an empty label")
        if label.isascii():
            labels.append(_normalize_ascii_label(label))
            continue
        try:
            labels.append(idna.alabel(label).decode("ascii"))
        except (idna.IDNAError, UnicodeError) as exc:
            raise NormalizationError(f"invalid IDN label: {exc}") from exc

    result = ".".join(labels)
    if len(result) > MAX_DOMAIN_LENGTH:
        raise NormalizationError("domain is longer than 253 characters")
    return result


def normalize_ip(value: str) -> str:
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        raise NormalizationError("IPv6 zone IDs are not supported")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise NormalizationError(f"invalid IP address: {value!r}") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.compressed


def normalize_email(value: str) -> str:
    text = value.strip()
    _reject_control_characters(text)
    if text.count("@") != 1:
        raise NormalizationError("email address needs exactly one @")
    local, domain = text.split("@")
    if not local:
        raise NormalizationError("email address has no local part")
    if len(local) > MAX_EMAIL_LOCAL_LENGTH:
        raise NormalizationError("email local part is longer than 64 characters")
    if any(char.isspace() for char in local):
        raise NormalizationError("email address contains whitespace")
    return f"{local.lower()}@{normalize_domain(domain)}"


def normalize_username(value: str) -> str:
    text = value.strip()
    _reject_control_characters(text)
    text = text.removeprefix("@")
    if not text:
        raise NormalizationError("username is empty")
    if any(char.isspace() for char in text):
        raise NormalizationError("username contains whitespace")
    if len(text) > MAX_USERNAME_LENGTH:
        raise NormalizationError("username is too long")
    if not text.strip("."):
        # "." and ".." in a profile URL point at the site itself, not at an account.
        raise NormalizationError("username cannot be made of dots only")
    return text.lower()


def normalize_asn(value: str) -> str:
    text = "".join(value.split()).upper().removeprefix("AS")
    if not (text.isascii() and text.isdigit()):
        raise NormalizationError(f"invalid AS number: {value!r}")
    number = int(text)
    if not 1 <= number <= 0xFFFFFFFF:
        raise NormalizationError(f"AS number out of range: {value!r}")
    return f"AS{number}"


def normalize_certificate(value: str) -> str:
    text = "".join(value.split()).replace(":", "").lower()
    if not _FINGERPRINT.match(text):
        raise NormalizationError("certificate must be a SHA-256 fingerprint (64 hex digits)")
    return text


def normalize_organization(value: str) -> str:
    _reject_control_characters(value)
    text = " ".join(value.split())
    if not text:
        raise NormalizationError("organization name is empty")
    return text.lower()


def normalize_url(value: str) -> str:
    text = value.strip()
    _reject_control_characters(text)
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise NormalizationError("URL must use http or https")
    if "@" in parts.netloc:
        raise NormalizationError("URL must not contain credentials")
    hostname = parts.hostname
    if not hostname:
        raise NormalizationError("URL has no host")
    try:
        port = parts.port
    except ValueError as exc:
        raise NormalizationError("URL has an invalid port") from exc

    if _is_ip_address(hostname):
        ip = normalize_ip(hostname)
        host = f"[{ip}]" if ":" in ip else ip
    else:
        host = normalize_domain(hostname)
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


_NORMALIZERS: dict[EntityType, Callable[[str], str]] = {
    EntityType.DOMAIN: normalize_domain,
    EntityType.HOST: normalize_domain,
    EntityType.IP: normalize_ip,
    EntityType.ASN: normalize_asn,
    EntityType.CERTIFICATE: normalize_certificate,
    EntityType.ORGANIZATION: normalize_organization,
    EntityType.EMAIL: normalize_email,
    EntityType.USERNAME: normalize_username,
    EntityType.ACCOUNT: normalize_url,
    EntityType.URL: normalize_url,
}


def normalize(entity_type: EntityType, value: str) -> str:
    """Return the canonical form of ``value``, or raise NormalizationError."""
    return _NORMALIZERS[entity_type](value)
