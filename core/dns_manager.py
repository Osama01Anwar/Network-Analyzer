"""
DNS configuration and resolution health.

A focused facade over :class:`~services.dns_service.DNSService`.
"""

from __future__ import annotations

from typing import Any

from core.adapter_manager import AdapterManager
from services.dns_service import DNSCacheEntry, DNSService, ResolutionResult


class DNSManager:
    """The machine's DNS servers and whether resolution works."""

    def __init__(
        self,
        service: DNSService | None = None,
        adapters: AdapterManager | None = None,
    ) -> None:
        self._dns = DNSService() if service is None else service
        self._adapters = AdapterManager() if adapters is None else adapters

    def servers(self) -> list[str]:
        """DNS servers configured on active adapters."""
        return self._dns.servers()

    def servers_by_adapter(self) -> dict[str, list[str]]:
        """DNS servers grouped by adapter name."""
        return {
            adapter.name: list(adapter.dns_servers)
            for adapter in self._adapters.adapters()
            if adapter.dns_servers
        }

    def resolve(self, hostname: str) -> ResolutionResult:
        """Resolve a hostname to its addresses."""
        return self._dns.resolve(hostname)

    def reverse(self, address: str) -> ResolutionResult:
        """Resolve an IP address to its hostname."""
        return self._dns.reverse(address)

    def working(self) -> bool:
        """Whether DNS resolution works at all."""
        return self._dns.working()

    def health(self) -> dict[str, Any]:
        """Resolver health across several well-known hosts."""
        return self._dns.health()

    def cache(self) -> list[DNSCacheEntry]:
        """The Windows DNS client cache."""
        return self._dns.cache()

    def flush(self) -> bool:
        """Flush the Windows DNS resolver cache."""
        return self._dns.flush_cache()

    def compare(self, hostname: str, servers: list[str] | None = None) -> dict[str, list[str]]:
        """
        Resolve one name against several servers and compare answers.

        Defaults to comparing the configured servers against public
        resolvers, which is how DNS hijacking or a stale record is
        distinguished from a genuine outage.
        """
        targets = servers or [*self.servers()[:2], "8.8.8.8", "1.1.1.1"]

        return self._dns.compare_servers(hostname, targets)

    def summary(self) -> dict[str, Any]:
        """A compact summary of DNS state."""
        health = self.health()

        return {
            "servers": self.servers(),
            "by_adapter": self.servers_by_adapter(),
            "working": health["working"],
            "success_rate": health["success_rate"],
            "average_ms": health["average_ms"],
            "cached_entries": len(self.cache()),
        }
