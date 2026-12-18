"""Email: address syntax and the mail setup of its domain (MX, SPF, DMARC).

Only DNS is used. No mail server is contacted and no message is sent, so the
check says whether the domain can receive mail, not whether the mailbox exists.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import date

from pydantic import JsonValue

from nos_eye.connectors.base import (
    Connector,
    ConnectorMeta,
    Context,
    EntityRef,
    Link,
    NewFinding,
    Result,
    ref,
)
from nos_eye.connectors.dns import dns_finding
from nos_eye.models import Confidence, Entity, EntityType, Outcome
from nos_eye.net.dns import NameNotFoundError
from nos_eye.net.errors import GatewayError
from nos_eye.net.limiter import Rate

# RFC 5322 dot-atom: what nearly every mail system accepts in a local part.
_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
_DOT_ATOM = re.compile(rf"^{_ATEXT}(?:\.{_ATEXT})*$")
MAX_ADDRESS_LENGTH = 254
# How each mail lookup is named in messages; reports match on these labels.
LOOKUP_LABELS = {"dns_mx": "MX", "dns_txt": "SPF", "dmarc": "DMARC"}
# Shared mailboxes rather than a person: RFC 2142 and common practice.
ROLE_ACCOUNTS = frozenset(
    {
        "abuse", "admin", "billing", "contact", "help", "hostmaster", "info", "marketing",
        "noc", "no-reply", "noreply", "office", "postmaster", "privacy", "sales", "security",
        "support", "webmaster",
    }
)  # fmt: skip


def syntax_problems(address: str) -> list[str]:
    """Why an address is not a usable mailbox address. Empty when it is fine."""
    problems: list[str] = []
    if len(address) > MAX_ADDRESS_LENGTH:
        problems.append("the address is longer than 254 characters")
    local, _, domain = address.rpartition("@")
    if not _DOT_ATOM.match(local):
        problems.append("the local part has characters or dots in places mail systems reject")
    if "." not in domain:
        problems.append("the domain has no dot")
    return problems


class EmailConnector(Connector):
    meta = ConnectorMeta(
        name="email_dns",
        accepts=frozenset({EntityType.EMAIL}),
        produces=frozenset({EntityType.DOMAIN, EntityType.HOST}),
        hosts=frozenset(),
        rate=Rate(10, per_seconds=1),
        api_key_env=None,
        key_required=False,
        storage="transient",
        commercial_use="allowed",
        terms_url=None,
        terms_checked_on=date(2026, 12, 18),
    )

    async def run(self, entity: Entity, ctx: Context) -> AsyncIterator[Result]:
        address = entity.normalized
        local, _, domain_name = address.rpartition("@")
        problems = syntax_problems(address)
        domain = EntityRef.maybe(EntityType.DOMAIN, domain_name)
        now = ctx.clock.now()
        data: dict[str, JsonValue] = {
            "valid": not problems,
            "problems": list[JsonValue](problems),
            "domain": domain_name,
            "role_account": local.split("+", 1)[0] in ROLE_ACCOUNTS,
            "subaddress": "+" in local,
        }
        yield Result(
            Outcome.FOUND,
            (
                NewFinding(
                    subject=ref(entity),
                    kind="email_syntax",
                    data=data,
                    evidence_url=None,
                    fetched_at=now,
                    confidence=Confidence.CONFIRMED,
                    confidence_reason="Checked locally against the address format.",
                    links=() if domain is None else (Link("email_domain", domain),),
                ),
            ),
        )
        if problems or domain is None:
            yield Result(
                Outcome.SKIPPED, message="The address is not valid, so DNS was not checked."
            )
            return
        lookups = (
            ("MX", domain.value, "dns_mx"),
            ("TXT", domain.value, "dns_txt"),
            ("TXT", f"_dmarc.{domain.value}", "dmarc"),
        )
        for rdtype, name, kind in lookups:
            yield await self._lookup(domain, ctx, rdtype, name, kind)

    async def _lookup(
        self, domain: EntityRef, ctx: Context, rdtype: str, name: str, kind: str
    ) -> Result:
        what = LOOKUP_LABELS[kind]
        try:
            records = await ctx.dns.query(name, rdtype, audit_host=domain.value)
        except NameNotFoundError:
            return Result(Outcome.NOT_FOUND, message=f"{what}: {name} does not exist.")
        except GatewayError as error:
            # The label leads the message, so reports can say which lookup failed.
            return Result(error.outcome, message=f"{what}: {error}")
        now = ctx.clock.now()
        findings = [
            finding
            for record in records
            if (finding := dns_finding(domain, kind, record, now)) is not None
            # Other TXT records say nothing about mail.
            and finding.kind != "dns_txt"
        ]
        if not findings:
            return Result(Outcome.NOT_FOUND, message=f"{what}: {domain.value} has no record.")
        return Result(Outcome.FOUND, tuple(findings))
