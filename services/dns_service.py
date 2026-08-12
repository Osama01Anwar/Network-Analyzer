"""
DNS resolution and cache inspection.

Built on the standard library's resolver rather than a third-party DNS
client, so it honours the system's configured servers, suffix search list
and hosts file -- which is what makes a diagnosis reflect what the
machine's own applications actually experience.
"""

from __future__ import annotations

import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Final

from core.logger import Logger
from utils.helpers import run_command

logger = Logger.get(__name__)

DEFAULT_TIMEOUT: Final = 3.0

#: Hosts used to prove that resolution works at all. Spread across
#: operators so one provider's outage is not read as a local DNS fault.
PROBE_HOSTS: Final = ("google.com", "cloudflare.com", "microsoft.com")


@dataclass(slots=True)
class ResolutionResult:
    """The outcome of a single forward or reverse lookup."""

    query: str
    success: bool
    addresses: list[str] = field(default_factory=list)
    hostname: str = ""
    elapsed_ms: float = 0.0
    error: str = ""

    @property
    def address(self) -> str:
        """The first resolved address, or an empty string."""
        return self.addresses[0] if self.addresses else ""

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "query": self.query,
            "success": self.success,
            "addresses": self.addresses,
            "hostname": self.hostname,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "error": self.error,
        }


@dataclass(slots=True)
class DNSCacheEntry:
    """One record from the Windows DNS client cache."""

    name: str
    record_type: str = ""
    ttl: int | None = None
    data: str = ""


class DNSService:
    """
    Forward and reverse DNS lookups, plus Windows cache inspection.

    Args:
        timeout: Seconds to wait for a lookup before giving up.
    """

    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

    def resolve(self, hostname: str) -> ResolutionResult:
        """
        Resolve a hostname to every address the system returns.

        Returns both IPv4 and IPv6 results, because a host that resolves
        only to AAAA records on an IPv4-only network is a specific and
        easily-missed failure mode.

        Args:
            hostname: The name to resolve.
        """
        started = time.perf_counter()

        # A global default is the only lever the stdlib resolver exposes;
        # it is restored immediately so this cannot leak into other code.
        previous = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout)

        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)

            addresses: list[str] = []

            for info in infos:
                address = info[4][0]

                if address not in addresses:
                    addresses.append(address)

            return ResolutionResult(
                query=hostname,
                success=bool(addresses),
                addresses=addresses,
                elapsed_ms=(time.perf_counter() - started) * 1000,
            )
        except (OSError, socket.gaierror) as exc:
            return ResolutionResult(
                query=hostname,
                success=False,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
            )
        finally:
            socket.setdefaulttimeout(previous)

    def reverse(self, address: str) -> ResolutionResult:
        """
        Resolve an IP address to its hostname via a PTR lookup.

        Args:
            address: The IPv4 or IPv6 address to look up.
        """
        started = time.perf_counter()

        previous = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout)

        try:
            hostname, _, _ = socket.gethostbyaddr(address)

            return ResolutionResult(
                query=address,
                success=True,
                hostname=hostname,
                elapsed_ms=(time.perf_counter() - started) * 1000,
            )
        except (OSError, socket.herror, socket.gaierror) as exc:
            return ResolutionResult(
                query=address,
                success=False,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
            )
        finally:
            socket.setdefaulttimeout(previous)

    def resolves(self, hostname: str) -> bool:
        """Whether ``hostname`` resolves successfully."""
        return self.resolve(hostname).success

    def working(self, hosts: tuple[str, ...] = PROBE_HOSTS) -> bool:
        """
        Whether DNS resolution works at all.

        Returns ``True`` as soon as any probe host resolves, so a single
        provider outage is not misreported as a broken resolver.
        """
        return any(self.resolves(host) for host in hosts)

    def health(self, hosts: tuple[str, ...] = PROBE_HOSTS) -> dict[str, Any]:
        """
        Measure resolver health across several well-known hosts.

        Returns:
            Per-host results plus the success rate and average latency.
        """
        results = [self.resolve(host) for host in hosts]
        successes = [result for result in results if result.success]

        average = (
            round(sum(result.elapsed_ms for result in successes) / len(successes), 2)
            if successes
            else None
        )

        return {
            "working": bool(successes),
            "resolved": len(successes),
            "attempted": len(results),
            "success_rate": round(len(successes) / len(results) * 100, 1) if results else 0.0,
            "average_ms": average,
            "results": [result.as_dict() for result in results],
        }

    def servers(self) -> list[str]:
        """
        Return the DNS servers configured on active adapters.

        Delegates to the IP Helper API rather than parsing ``ipconfig``.
        """
        from services import windows_api

        try:
            return windows_api.dns_servers()
        except OSError as exc:
            logger.debug("Could not read DNS servers: %s", exc)

            return []

    def cache(self) -> list[DNSCacheEntry]:
        """
        Read the Windows DNS client cache.

        Uses PowerShell's ``Get-DnsClientCache``, since ``ipconfig
        /displaydns`` output is localised and far harder to parse
        reliably.

        Returns:
            Cached records, or an empty list if the cache is unavailable.
        """
        returncode, stdout, _ = run_command(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-DnsClientCache | "
                "Select-Object Entry,Type,TimeToLive,Data | "
                "ConvertTo-Csv -NoTypeInformation",
            ],
            timeout=20,
        )

        if returncode != 0:
            return []

        import csv
        import io

        entries: list[DNSCacheEntry] = []

        try:
            for row in csv.DictReader(io.StringIO(stdout)):
                name = (row.get("Entry") or "").strip()

                if not name:
                    continue

                ttl = row.get("TimeToLive") or ""

                entries.append(
                    DNSCacheEntry(
                        name=name,
                        record_type=(row.get("Type") or "").strip(),
                        ttl=int(ttl) if ttl.isdigit() else None,
                        data=(row.get("Data") or "").strip(),
                    )
                )
        except csv.Error as exc:
            logger.debug("Could not parse the DNS cache: %s", exc)

        return entries

    def flush_cache(self) -> bool:
        """
        Flush the Windows DNS resolver cache.

        Returns:
            ``True`` if the cache was flushed. Requires Administrator on
            some Windows builds; returns ``False`` rather than raising.
        """
        returncode, _, stderr = run_command(["ipconfig", "/flushdns"], timeout=15)

        if returncode != 0:
            logger.warning("Could not flush the DNS cache: %s", stderr.strip())

            return False

        logger.info("Flushed the DNS resolver cache")

        return True

    def nslookup(self, hostname: str, server: str | None = None) -> str:
        """
        Run ``nslookup`` and return its raw output.

        Useful for querying a *specific* server, which the stdlib
        resolver cannot do -- the usual way to prove that the configured
        DNS server is the faulty component.

        Args:
            hostname: The name to look up.
            server: DNS server to query. Defaults to the system's.
        """
        command = ["nslookup", hostname]

        if server:
            command.append(server)

        _, stdout, stderr = run_command(command, timeout=self.timeout + 10)

        return stdout or stderr

    def resolve_via(self, hostname: str, server: str) -> list[str]:
        """
        Resolve ``hostname`` using a specific DNS server.

        Args:
            hostname: The name to resolve.
            server: The DNS server to query.

        Returns:
            Every address parsed from the response, which is empty if the
            server did not answer.
        """
        output = self.nslookup(hostname, server)

        # Skip the header block, which repeats the server's own address
        # and would otherwise be mistaken for an answer.
        _, _, answer = output.partition("Name:")

        return re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", answer or "")

    def compare_servers(self, hostname: str, servers: list[str]) -> dict[str, list[str]]:
        """
        Resolve one name against several servers and compare answers.

        Divergent answers point at DNS hijacking, a stale cache or a
        split-horizon setup.
        """
        return {server: self.resolve_via(hostname, server) for server in servers}
