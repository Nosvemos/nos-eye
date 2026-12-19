"""Vulnerability checks for authorized domains: tls-check, waf, nuclei, and leakix.

Every answer here is invented; nothing touches the network.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import sys
from typing import Any

import httpx
import pytest
import respx
from fakes import FakeClock
from scanning import (
    ConnectorHarness,
    FakeLookup,
    FakeNuclei,
    FakeTls,
    make_entity,
    pinned,
    source_resolver,
)

import nos_eye.net.nuclei
import nos_eye.net.tls
from nos_eye import engine
from nos_eye.connectors.base import AuditedTls, ConnectorMeta
from nos_eye.connectors.vuln import (
    MAX_MATCHES,
    VULN_CONNECTORS,
    LeakixConnector,
    NucleiConnector,
    TlsCheckConnector,
    WafConnector,
    detect,
    nuclei_match,
)
from nos_eye.models import Confidence, EntityType, Outcome
from nos_eye.net.dns import DnsError
from nos_eye.net.errors import (
    BlockedError,
    BudgetExhaustedError,
    MalformedResponseError,
    RequestTimeoutError,
    TargetRejectedError,
)
from nos_eye.net.gateway import Gateway, MemoryAuditSink
from nos_eye.net.limiter import Rate
from nos_eye.net.nuclei import (
    EXCLUDED_TAGS,
    TEMPLATES,
    NucleiMissingError,
    NucleiRun,
    ProcessNucleiRunner,
    arguments,
)
from nos_eye.net.tls import SslTlsProber, TlsAnswer, _context

DOMAIN = "example.com"
ADDRESS = "93.184.216.34"
KEY = "test-leakix-key"


def domain() -> Any:
    return make_entity(EntityType.DOMAIN, DOMAIN)


def resolves() -> FakeLookup:
    return FakeLookup({(DOMAIN, "A"): ["10.0.0.5", ADDRESS]})


def test_every_vuln_source_needs_authorization() -> None:
    for connector in VULN_CONNECTORS:
        assert connector.meta.needs_authorization
    assert TlsCheckConnector.meta.checks_tls
    assert WafConnector.meta.fetches_target
    assert NucleiConnector.meta.runs_nuclei
    assert LeakixConnector.meta.opt_in
    assert LeakixConnector.meta.commercial_use == "forbidden"
    assert LeakixConnector.meta.storage == "transient"
    for name in ("tls-check", "waf", "leakix"):
        assert name in engine.DOMAIN_SOURCES
    assert "nuclei" in engine.DEEP_DOMAIN_SOURCES
    assert "nuclei" not in engine.DOMAIN_SOURCES + engine.HOST_SOURCES + engine.DEEP_HOST_SOURCES
    assert {"tls-check", "waf"} <= set(engine.DEEP_HOST_SOURCES)


@pytest.mark.parametrize("flag", ["checks_tls", "runs_nuclei", "fetches_target"])
def test_a_source_that_contacts_the_target_must_need_authorization(flag: str) -> None:
    with pytest.raises(ValueError, match="authorization"):
        ConnectorMeta(
            name="x",
            accepts=frozenset({EntityType.DOMAIN}),
            produces=frozenset(),
            hosts=frozenset(),
            rate=Rate(1, per_seconds=1),
            api_key_env=None,
            key_required=False,
            storage="allowed",
            commercial_use="allowed",
            terms_url=None,
            terms_checked_on=TlsCheckConnector.meta.terms_checked_on,
            **{flag: True},
        )


# --- tls-check ---------------------------------------------------------------------------

CERTIFICATE = {
    "subject": ((("commonName", DOMAIN),),),
    "issuer": ((("countryName", "US"),), (("organizationName", "Invented CA"),)),
    "subjectAltName": (("DNS", DOMAIN), ("DNS", f"www.{DOMAIN}")),
    # The fake clock starts on 2026-12-17.
    "notAfter": "Mar  1 12:00:00 2027 GMT",
}


def tls_answers(**overrides: TlsAnswer) -> dict[Any, TlsAnswer]:
    answers: dict[Any, TlsAnswer] = {
        (ADDRESS, None, True): TlsAnswer("accepted", "TLSv1.3", CERTIFICATE),
        (ADDRESS, "TLSv1.0", False): TlsAnswer("accepted", "TLSv1"),
        (ADDRESS, "TLSv1.2", False): TlsAnswer("accepted", "TLSv1.2"),
        (ADDRESS, "TLSv1.3", False): TlsAnswer("accepted", "TLSv1.3"),
    }
    for version, answer in overrides.items():
        answers[(ADDRESS, None if version == "default" else version, version == "default")] = answer
    return answers


def run_tls(answers: dict[Any, TlsAnswer], lookup: FakeLookup | None = None) -> Any:
    tls = FakeTls(answers)
    [result] = ConnectorHarness(lookup or resolves(), tls=tls).run(TlsCheckConnector(), domain())
    return result, tls


def test_tls_check_reports_versions_trust_and_expiry() -> None:
    result, tls = run_tls(tls_answers())
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "tls_check"
    assert finding.confidence is Confidence.CONFIRMED
    assert finding.data == {
        "address": ADDRESS,
        "port": 443,
        "negotiated": "TLSv1.3",
        "protocols": {"TLSv1.0": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
        "trusted": True,
        "verify_error": None,
        "certificate": {
            "subject": DOMAIN,
            "issuer": "Invented CA",
            "names": 2,
            "not_after": "2027-03-01T12:00:00+00:00",
            "days_left": 74,
        },
        "issues": ["TLS 1.0 accepted"],
    }
    # The private address is never contacted; every handshake names the domain.
    assert {address for address, *_ in tls.handshakes} == {ADDRESS}
    assert {name for _, _, name, _, _ in tls.handshakes} == {DOMAIN}
    assert len(tls.handshakes) == 5


def test_tls_check_reports_an_untrusted_or_expiring_certificate() -> None:
    expiring = {**CERTIFICATE, "notAfter": "Dec 27 12:00:00 2026 GMT"}
    result, _ = run_tls(
        tls_answers(
            default=TlsAnswer("accepted", "TLSv1.2", expiring), **{"TLSv1.3": TlsAnswer("refused")}
        )
    )
    assert result.findings[0].data["issues"] == [
        "TLS 1.0 accepted",
        "TLS 1.3 not supported",
        "certificate expires in 10 days",
    ]
    result, _ = run_tls(
        tls_answers(default=TlsAnswer("untrusted", verify_error="self-signed certificate"))
    )
    data = result.findings[0].data
    assert data["trusted"] is False
    assert data["certificate"] is None
    assert "certificate not trusted: self-signed certificate" in data["issues"]


def test_tls_check_without_https_is_not_found() -> None:
    result, tls = run_tls(tls_answers(default=TlsAnswer("closed")))
    assert result.outcome is Outcome.NOT_FOUND
    assert "port 443" in (result.message or "")
    assert len(tls.handshakes) == 1
    result, tls = run_tls({}, FakeLookup({(DOMAIN, "A"): ["192.168.1.10"]}))
    assert result.outcome is Outcome.NOT_FOUND
    assert not tls.handshakes
    result, _ = run_tls({}, FakeLookup(missing={DOMAIN}))
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize(
    ("state", "outcome"),
    [("no_answer", Outcome.UNKNOWN), ("refused", Outcome.UNKNOWN), ("unreachable", Outcome.ERROR)],
)
def test_tls_check_failures_are_never_not_found(state: str, outcome: Outcome) -> None:
    answers = {(ADDRESS, None, True): TlsAnswer(state)}  # type: ignore[arg-type]
    result, _ = run_tls(answers)
    assert result.outcome is outcome


def test_tls_check_reports_a_server_that_speaks_only_old_versions() -> None:
    answers = {
        (ADDRESS, "TLSv1.0", False): TlsAnswer("accepted", "TLSv1"),
        (ADDRESS, "TLSv1.1", False): TlsAnswer("accepted", "TLSv1.1"),
    }
    result, _ = run_tls(answers)
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.data["protocols"] == {
        "TLSv1.0": True,
        "TLSv1.1": True,
        "TLSv1.2": False,
        "TLSv1.3": False,
    }
    assert finding.data["trusted"] is None and finding.data["certificate"] is None
    assert finding.data["issues"][:3] == [
        "handshake with default settings refused",
        "TLS 1.0 accepted",
        "TLS 1.1 accepted",
    ]


def test_tls_check_reads_a_malformed_certificate_without_failing() -> None:
    odd = {"subject": "not a tuple", "issuer": ((("x",),),), "notAfter": "soon"}
    result, _ = run_tls(tls_answers(default=TlsAnswer("accepted", "TLSv1.3", odd)))
    assert result.findings[0].data["certificate"] == {
        "subject": None,
        "issuer": None,
        "names": 0,
    }


def test_tls_check_dns_failure_is_an_error() -> None:
    lookup = FakeLookup(errors={(DOMAIN, "A"): DnsError("timed out", host=DOMAIN)})
    with pytest.raises(DnsError):
        ConnectorHarness(lookup).run(TlsCheckConnector(), domain())


def test_tls_check_accepts_a_host() -> None:
    host = make_entity(EntityType.HOST, f"www.{DOMAIN}")
    lookup = FakeLookup({(f"www.{DOMAIN}", "A"): [ADDRESS]})
    [result] = ConnectorHarness(lookup, tls=FakeTls(tls_answers())).run(TlsCheckConnector(), host)
    assert result.findings[0].subject.type is EntityType.HOST


def test_audited_tls_refuses_private_addresses_and_counts_the_budget() -> None:
    async def main() -> None:
        clock = FakeClock()
        audit = MemoryAuditSink()
        tls = FakeTls(tls_answers())
        async with Gateway(resolver=source_resolver(), clock=clock, max_requests=1) as gateway:
            audited = AuditedTls(tls, source="tls-check", clock=clock, audit=audit, gateway=gateway)

            async def shake(address: str) -> TlsAnswer:
                return await audited.handshake(
                    ipaddress.ip_address(address),
                    443,
                    server_name=DOMAIN,
                    version=None,
                    verify=True,
                    timeout=1,
                )

            with pytest.raises(TargetRejectedError):
                await shake("127.0.0.1")
            assert (await shake(ADDRESS)).state == "accepted"
            with pytest.raises(BudgetExhaustedError):
                await shake(ADDRESS)
        assert [entry.host for entry in audit.entries] == ["127.0.0.1", ADDRESS, ADDRESS]
        assert len(tls.handshakes) == 1

    asyncio.run(main())


def test_tls_context_pins_one_version() -> None:
    old = _context("TLSv1.0", verify=False)
    assert old.minimum_version == old.maximum_version == ssl.TLSVersion.TLSv1
    assert old.verify_mode == ssl.CERT_NONE
    default = _context(None, verify=True)
    assert default.verify_mode == ssl.CERT_REQUIRED
    assert default.check_hostname


@pytest.mark.parametrize(
    ("error", "state"),
    [
        (ssl.SSLCertVerificationError("bad"), "untrusted"),
        (ssl.SSLError("alert"), "refused"),
        (ConnectionRefusedError(), "closed"),
        (ConnectionResetError(), "refused"),
        (OSError(101, "Network is unreachable"), "unreachable"),
    ],
)
def test_ssl_prober_maps_failures(
    monkeypatch: pytest.MonkeyPatch, error: Exception, state: str
) -> None:
    async def fail(*args: Any, **kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(nos_eye.net.tls, "_open", fail)
    answer = asyncio.run(
        SslTlsProber().handshake(
            ipaddress.ip_address(ADDRESS),
            443,
            server_name=DOMAIN,
            version=None,
            verify=True,
            timeout=1,
        )
    )
    assert answer.state == state


def test_ssl_prober_reports_a_timeout_as_no_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(10)

    monkeypatch.setattr(nos_eye.net.tls, "_open", hang)
    answer = asyncio.run(
        SslTlsProber().handshake(
            ipaddress.ip_address(ADDRESS),
            443,
            server_name=DOMAIN,
            version="TLSv1.2",
            verify=False,
            timeout=0.01,
        )
    )
    assert answer.state == "no_answer"


# --- waf ---------------------------------------------------------------------------------


def home(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned(DOMAIN), path="/")


def run_waf() -> Any:
    [result] = ConnectorHarness().run(WafConnector(), domain())
    return result


def test_waf_names_products_from_headers_and_cookies() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = home(mock).respond(
            403,
            headers=[
                ("server", "cloudflare"),
                ("cf-ray", "8f00000000000000-AMS"),
                ("set-cookie", "__cf_bm=abc; path=/; HttpOnly"),
                ("set-cookie", "incap_ses_123_456=xyz; path=/"),
            ],
            content=b"<html>Attention required</html>",
        )
        result = run_waf()
    assert result.outcome is Outcome.FOUND
    [finding] = result.findings
    assert finding.kind == "waf"
    assert finding.confidence is Confidence.LIKELY
    assert finding.evidence_url == f"https://{DOMAIN}/"
    assert finding.data == {
        "url": f"https://{DOMAIN}/",
        "status": 403,
        "products": [
            {
                "name": "Cloudflare",
                "role": "cdn_waf",
                "signals": ["cf-ray header", "server header", "__cf_bm cookie"],
            },
            {"name": "Imperva", "role": "waf", "signals": ["incap_ses_ cookie"]},
        ],
    }
    # One plain GET of the home page: no query, no attack-like path.
    [call] = route.calls
    assert call.request.url.path == "/"
    assert not call.request.url.query


def test_waf_without_a_signature_is_not_found() -> None:
    with respx.mock(assert_all_called=False) as mock:
        home(mock).respond(200, headers={"server": "nginx"})
        result = run_waf()
    assert result.outcome is Outcome.NOT_FOUND


def test_waf_does_not_follow_a_redirect() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = home(mock).respond(
            301, headers={"location": "https://other.example/", "x-amz-cf-id": "abc"}
        )
        result = run_waf()
    assert route.call_count == 1
    assert result.findings[0].data["products"][0]["name"] == "Amazon CloudFront"


def test_waf_rate_limited_is_blocked() -> None:
    with respx.mock(assert_all_called=False) as mock:
        home(mock).respond(429)
        with pytest.raises(BlockedError):
            run_waf()


def test_waf_reads_malformed_cookies_without_failing() -> None:
    assert detect({"set-cookie": ";;==,,  ;", "server": ""}) == []
    assert detect({"set-cookie": "BIGipServerpool=1.2.3.4"})[0]["name"] == "F5 BIG-IP"


def test_waf_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        home(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run_waf()


# --- nuclei ------------------------------------------------------------------------------


def nuclei_line(template: str, severity: str, matched: str, **extra: Any) -> str:
    return json.dumps(
        {
            "template-id": template,
            "info": {
                "name": f"Invented {template}",
                "severity": severity,
                "tags": "exposure,config",
                "reference": ["https://docs.example/fix", "not a url"],
            },
            "type": "http",
            "host": f"https://{DOMAIN}",
            "matched-at": matched,
            "matcher-name": "status",
            "extracted-results": ["secret-value"],
            "request": "GET /.git/config HTTP/1.1",
            "response": "HTTP/1.1 200 OK\r\n\r\n[core]",
            "curl-command": "curl ...",
            **extra,
        }
    )


def run_nuclei(nuclei: FakeNuclei, lookup: FakeLookup | None = None) -> Any:
    [result] = ConnectorHarness(lookup or resolves(), nuclei=nuclei).run(
        NucleiConnector(), domain()
    )
    return result


def test_nuclei_keeps_matches_without_bodies_or_extracted_values() -> None:
    lines = (
        nuclei_line("tech-detect", "info", f"https://{DOMAIN}/"),
        nuclei_line("git-config", "medium", f"https://{DOMAIN}/.git/config"),
        nuclei_line("git-config", "medium", f"https://{DOMAIN}/.git/config"),
    )
    nuclei = FakeNuclei(NucleiRun(0, lines, ""))
    result = run_nuclei(nuclei)
    assert result.outcome is Outcome.FOUND
    assert [f.data["template_id"] for f in result.findings] == ["git-config", "tech-detect"]
    finding = result.findings[0]
    assert finding.kind == "nuclei_match"
    assert finding.evidence_url == f"https://{DOMAIN}/.git/config"
    assert finding.data == {
        "template_id": "git-config",
        "name": "Invented git-config",
        "severity": "medium",
        "matched_at": f"https://{DOMAIN}/.git/config",
        "type": "http",
        "matcher": "status",
        "tags": ["exposure", "config"],
        "references": ["https://docs.example/fix"],
    }
    assert "secret-value" not in json.dumps([f.data for f in result.findings])
    assert nuclei.targets[0][0] == DOMAIN


def test_nuclei_with_no_match_is_not_found() -> None:
    result = run_nuclei(FakeNuclei(NucleiRun(0, (), "")))
    assert result.outcome is Outcome.NOT_FOUND


def test_nuclei_not_installed_is_skipped() -> None:
    result = run_nuclei(FakeNuclei())
    assert result.outcome is Outcome.SKIPPED
    assert "not installed" in (result.message or "")


def test_nuclei_does_not_run_on_a_private_or_missing_target() -> None:
    nuclei = FakeNuclei(NucleiRun(0, (), ""))
    result = run_nuclei(nuclei, FakeLookup({(DOMAIN, "A"): ["10.0.0.5"]}))
    assert result.outcome is Outcome.NOT_FOUND
    assert not nuclei.targets


def test_nuclei_malformed_output_is_unknown_not_not_found() -> None:
    result = run_nuclei(FakeNuclei(NucleiRun(0, ("garbage", "[1, 2]", '{"info": {}}'), "")))
    assert result.outcome is Outcome.UNKNOWN
    mixed = (nuclei_line("tech-detect", "nonsense", f"https://{DOMAIN}/"), "garbage")
    result = run_nuclei(FakeNuclei(NucleiRun(0, mixed, "")))
    assert result.outcome is Outcome.FOUND
    assert result.findings[0].data["severity"] == "unknown"
    assert "1 output lines" in (result.message or "")


def test_nuclei_timeout_and_failures_are_errors() -> None:
    assert run_nuclei(FakeNuclei(TimeoutError())).outcome is Outcome.ERROR
    assert run_nuclei(FakeNuclei(FileNotFoundError(2, "gone"))).outcome is Outcome.ERROR
    failed = run_nuclei(
        FakeNuclei(NucleiRun(1, (), "\x1b[31m[FTL] could not load templates\x1b[0m\n"))
    )
    assert failed.outcome is Outcome.ERROR
    assert failed.message == "nuclei exited with status 1: [FTL] could not load templates"


def test_nuclei_caps_the_matches() -> None:
    lines = tuple(
        nuclei_line(f"t{n}", "info", f"https://{DOMAIN}/{n}") for n in range(MAX_MATCHES + 5)
    )
    result = run_nuclei(FakeNuclei(NucleiRun(0, lines, "")))
    assert len(result.findings) == MAX_MATCHES
    assert "5 more matches" in (result.message or "")


def test_nuclei_match_rejects_lines_without_a_template() -> None:
    assert nuclei_match('{"info": {"name": "x"}, "matched-at": "https://example.com/"}') is None
    assert nuclei_match("not json") is None


def test_nuclei_arguments_use_detection_templates_only() -> None:
    args = arguments(DOMAIN)
    templates = [args[i + 1] for i, arg in enumerate(args) if arg == "-templates"]
    assert templates == list(TEMPLATES)
    assert not any("cve" in folder or "fuzz" in folder for folder in templates)
    excluded = args[args.index("-exclude-tags") + 1].split(",")
    assert set(excluded) == set(EXCLUDED_TAGS)
    for tag in ("intrusive", "fuzz", "dos", "bruteforce", "default-login", "rce", "sqli", "oast"):
        assert tag in excluded
    for flag in ("-no-interactsh", "-restrict-local-network-access", "-omit-raw", "-jsonl"):
        assert flag in args
    assert args[args.index("-target") + 1] == DOMAIN
    assert args[args.index("-rate-limit") + 1] == "10"
    header = args[args.index("-header") + 1]
    assert header.startswith("User-Agent: nos-eye/")


def test_nuclei_runner_without_the_program_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOS_EYE_NUCLEI", raising=False)
    monkeypatch.setattr(nos_eye.net.nuclei.shutil, "which", lambda name: None)
    with pytest.raises(NucleiMissingError, match="NOS_EYE_NUCLEI"):
        ProcessNucleiRunner().binary()


def test_nuclei_runner_reads_the_program_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runs this Python in place of nuclei: no network, no scanner."""
    script = "import sys; print('{\"a\": 1}'); print(''); sys.stderr.write('done')"
    monkeypatch.setattr(nos_eye.net.nuclei, "arguments", lambda target: ["-c", script])
    run = asyncio.run(ProcessNucleiRunner(sys.executable).run(DOMAIN, timeout=60))
    assert run == NucleiRun(0, ('{"a": 1}',), "done")


# --- leakix ------------------------------------------------------------------------------


def leakix(mock: respx.MockRouter) -> respx.Route:
    return mock.get(scheme="https", host=pinned("leakix.net"), path=f"/domain/{DOMAIN}")


def run_leakix() -> Any:
    [result] = ConnectorHarness(api_key=KEY).run(LeakixConnector(), domain())
    return result


def event(**extra: Any) -> dict[str, Any]:
    return {
        "event_type": "service",
        "event_source": "HttpPlugin",
        "host": f"www.{DOMAIN}",
        "ip": ADDRESS,
        "port": "443",
        "protocol": "https",
        "time": "2026-12-01T00:00:00Z",
        "summary": "HTTP/1.1 200 OK ... body text",
        "service": {
            "software": {"name": "nginx", "version": "1.25.0"},
            "credentials": {"username": "admin", "password": "invented", "key": "x"},
        },
        "http": {"header": {"set-cookie": "session=abc"}},
        "geoip": {"city_name": "Invented City"},
        **extra,
    }


def test_leakix_keeps_services_and_leaks_without_summary_or_credentials() -> None:
    leak = event(
        event_type="leak",
        event_source="GitConfigHttpPlugin",
        leak={
            "stage": "open",
            "type": "config",
            "severity": "high",
            "dataset": {"rows": 0, "files": 3, "size": 2048, "infected": False},
        },
    )
    with respx.mock(assert_all_called=False) as mock:
        route = leakix(mock).respond(json={"Services": [event(), event()], "Leaks": [leak]})
        result = run_leakix()
    assert result.outcome is Outcome.FOUND
    leaks, services = result.findings
    assert leaks.kind == "leakix_leaks"
    assert leaks.data == {
        "count": 1,
        "events": [
            {
                "host": f"www.{DOMAIN}",
                "ip": ADDRESS,
                "protocol": "https",
                "time": "2026-12-01T00:00:00Z",
                "port": 443,
                "plugin": "GitConfigHttpPlugin",
                "software": "nginx 1.25.0",
                "type": "config",
                "severity": "high",
                "stage": "open",
                "files": 3,
                "size": 2048,
            }
        ],
    }
    assert services.kind == "leakix_services"
    assert services.data["count"] == 1
    assert services.evidence_url == f"https://leakix.net/domain/{DOMAIN}"
    text = json.dumps([leaks.data, services.data])
    for secret in ("invented", "admin", "body text", "session=abc", "Invented City"):
        assert secret not in text
    request = route.calls[0].request
    assert request.headers["api-key"] == KEY
    assert request.headers["accept"] == "application/json"


@pytest.mark.parametrize(
    "answer",
    [
        {"status_code": 204},
        {"json": {"Services": None, "Leaks": None}},
        {"json": {"Services": [], "Leaks": []}},
    ],
)
def test_leakix_empty_response_is_not_found(answer: dict[str, Any]) -> None:
    with respx.mock(assert_all_called=False) as mock:
        leakix(mock).respond(**answer)
        result = run_leakix()
    assert result.outcome is Outcome.NOT_FOUND


@pytest.mark.parametrize("status", [401, 429])
def test_leakix_refusal_is_blocked(status: int) -> None:
    with respx.mock(assert_all_called=False) as mock:
        leakix(mock).respond(status)
        with pytest.raises(BlockedError):
            run_leakix()


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"Services": "x"}', b'{"Leaks": [1, 2]}'])
def test_leakix_malformed_response(body: bytes) -> None:
    with respx.mock(assert_all_called=False) as mock:
        leakix(mock).respond(200, content=body, headers={"content-type": "application/json"})
        with pytest.raises(MalformedResponseError):
            run_leakix()


def test_leakix_timeout() -> None:
    with respx.mock(assert_all_called=False) as mock:
        leakix(mock).mock(side_effect=httpx.ReadTimeout("slow"))
        with pytest.raises(RequestTimeoutError):
            run_leakix()
