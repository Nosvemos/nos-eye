"""Plan and run dorks for one target.

`plan` decides, without any network access, which dorks apply and which are
skipped because the target is not authorized. `run_api` sends the planned
queries through one provider.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from nos_eye.dorks.providers.base import SearchHit, SearchProvider
from nos_eye.dorks.render import (
    VariableError,
    applicable,
    check_value,
    operators_in,
    render,
    search_links,
)
from nos_eye.dorks.schema import Dork
from nos_eye.models import EntityType, Outcome, ScopeEntry
from nos_eye.net.errors import GatewayError
from nos_eye.net.gateway import AuditEntry, Gateway, MemoryAuditSink

NOT_AUTHORIZED = "Needs a domain marked authorized in the case scope."


@dataclass
class DorkResult:
    dork: Dork
    query: str | None
    outcome: Outcome | None = None
    reason: str | None = None
    links: dict[str, str] = field(default_factory=dict)
    hits: list[SearchHit] = field(default_factory=list)
    audit: list[AuditEntry] = field(default_factory=list)

    @property
    def runnable(self) -> bool:
        return self.query is not None and self.outcome is None


def domain_authorized(domain: str, scope: Iterable[ScopeEntry]) -> bool:
    """Whether the domain equals, or lies below, an authorized scope domain."""
    return any(
        entry.authorized
        and entry.kind is EntityType.DOMAIN
        and (domain == entry.value or domain.endswith("." + entry.value))
        for entry in scope
    )


def plan(
    dorks: Sequence[Dork],
    values: Mapping[str, str],
    scope: Iterable[ScopeEntry],
    *,
    categories: Iterable[str] | None = None,
) -> list[DorkResult]:
    """Render every applicable dork. No network access."""
    wanted = None if categories is None else set(categories)
    scope = list(scope)
    results = []
    for dork in dorks:
        if not applicable(dork, values):
            continue
        if wanted is not None and dork.category not in wanted:
            continue
        try:
            query = render(dork, values)
        except VariableError as error:
            results.append(DorkResult(dork, None, Outcome.SKIPPED, str(error)))
            continue
        # Compare the domain as the query uses it: normalized, so that "Example.COM."
        # and an internationalized spelling match their scope entry.
        if dork.scope == "authorized" and not domain_authorized(
            check_value("domain", values["domain"]) if "domain" in values else "", scope
        ):
            results.append(
                DorkResult(
                    dork,
                    None,
                    Outcome.SKIPPED,
                    NOT_AUTHORIZED,
                )
            )
            continue
        results.append(DorkResult(dork, query, links=search_links(query)))
    return results


async def run_api(
    planned: Sequence[DorkResult],
    provider: SearchProvider,
    gateway: Gateway,
    api_key: str | None,
) -> list[DorkResult]:
    """Send each runnable query through the provider. Fills outcome, hits, and audit."""
    meta = provider.meta
    if not api_key:
        for result in planned:
            if result.runnable:
                result.outcome = Outcome.SKIPPED
                result.reason = f"Set {meta.api_key_env} to use {meta.name}."
        return list(planned)
    policy = meta.policy()
    assert policy is not None

    async def one(result: DorkResult) -> None:
        assert result.query is not None
        missing = provider.unsupported(operators_in(result.query))
        if missing:
            result.outcome = Outcome.SKIPPED
            result.reason = f"{meta.name} does not support: {' '.join(missing)}"
            return
        audit = MemoryAuditSink()
        http = gateway.for_source(policy, api_key=api_key, audit=audit)
        try:
            result.hits = await provider.search(result.query, http)
        except GatewayError as error:
            result.outcome = error.outcome
            result.reason = str(error)
        else:
            result.outcome = Outcome.FOUND if result.hits else Outcome.NOT_FOUND
        result.audit = audit.entries

    # One at a time: the provider's rate limit applies anyway, and order stays stable.
    for result in planned:
        if result.runnable:
            await one(result)
    return list(planned)
