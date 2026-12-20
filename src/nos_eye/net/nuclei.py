"""Runs the nuclei scanner for the detection scan on authorized targets.

nuclei (MIT, https://github.com/projectdiscovery/nuclei) is not a Python
dependency: it is a separate program the user installs. nos-eye runs it with
detection templates only and reads its JSON lines; when it is not installed the
source is skipped.
"""

from __future__ import annotations

import asyncio
import os
import shutil
from dataclasses import dataclass
from typing import Protocol

from nos_eye.net.gateway import USER_AGENT

BINARY_ENV = "NOS_EYE_NUCLEI"

# Template folders below the nuclei-templates root that detect, not exploit.
TEMPLATES = (
    "http/exposures/",
    "http/misconfiguration/",
    "http/technologies/",
    "http/takeovers/",
    "ssl/",
    "dns/",
)
# Excluded even inside those folders: anything that attacks, guesses
# passwords, floods, or needs an out-of-band callback.
EXCLUDED_TAGS = (
    "intrusive",
    "fuzz",
    "dast",
    "dos",
    "bruteforce",
    "brute-force",
    "default-login",
    "rce",
    "sqli",
    "xss",
    "lfi",
    "ssrf",
    "oast",
    "headless",
)
RATE_LIMIT = 10
MAX_OUTPUT_BYTES = 10_000_000


class NucleiMissingError(Exception):
    """nuclei is not installed, or NOS_EYE_NUCLEI does not name a program."""


@dataclass(frozen=True)
class NucleiRun:
    returncode: int
    lines: tuple[str, ...]
    error: str


class NucleiRunner(Protocol):
    async def run(self, target: str, *, timeout: float) -> NucleiRun:
        """Scan one target. Raises NucleiMissingError or TimeoutError."""
        ...


def arguments(target: str) -> list[str]:
    """The nuclei command line after the program name."""
    return [
        "-target",
        target,
        *(item for folder in TEMPLATES for item in ("-templates", folder)),
        "-exclude-tags",
        ",".join(EXCLUDED_TAGS),
        "-type",
        "http,ssl,dns",
        # No OAST callbacks, no private networks, no update checks, no cloud upload.
        "-no-interactsh",
        "-restrict-local-network-access",
        "-disable-update-check",
        "-rate-limit",
        str(RATE_LIMIT),
        "-concurrency",
        "5",
        "-bulk-size",
        "1",
        "-timeout",
        "10",
        "-header",
        f"User-Agent: {USER_AGENT}",
        "-jsonl",
        "-silent",
        "-omit-raw",
        "-omit-template",
        "-no-color",
        "-no-stdin",
    ]


class ProcessNucleiRunner:
    """Runs the installed nuclei program."""

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary

    def binary(self) -> str:
        configured = self._binary or os.environ.get(BINARY_ENV)
        found = shutil.which(configured) if configured else shutil.which("nuclei")
        if not found:
            raise NucleiMissingError(
                f"nuclei is not installed. Install it, run `nuclei -update-templates`,"
                f" or set {BINARY_ENV} to its path."
            )
        return found

    async def run(self, target: str, *, timeout: float) -> NucleiRun:
        process = await asyncio.create_subprocess_exec(
            self.binary(),
            *arguments(target),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(timeout):
                stdout, stderr = await process.communicate()
        finally:
            # On a timeout, and also when the scan is cancelled or another check
            # fails: nuclei must never keep sending requests after its scan ended.
            if process.returncode is None:
                process.kill()
                await process.wait()
        text = stdout[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")
        return NucleiRun(
            returncode=process.returncode or 0,
            lines=tuple(line for line in text.splitlines() if line.strip()),
            error=stderr[-2000:].decode("utf-8", errors="replace"),
        )
