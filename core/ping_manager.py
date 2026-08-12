"""
Ping and reachability testing.

A focused facade over :class:`~core.diagnostics.Diagnostics`, which owns
the ping implementation and its output parsing.
"""

from __future__ import annotations

from typing import Any

from core.diagnostics import Diagnostics, PingResult
from utils.constants import PING_HOST, SECONDARY_PING_HOST


class PingManager:
    """Latency and reachability measurement."""

    def __init__(self, diagnostics: Diagnostics | None = None) -> None:
        self._diagnostics = Diagnostics() if diagnostics is None else diagnostics

    def ping(self, host: str = PING_HOST, count: int = 4) -> PingResult | None:
        """
        Ping a host.

        Args:
            host: Target hostname or IP.
            count: Echo requests to send.

        Returns:
            The result, or ``None`` if ping could not run at all.
        """
        return self._diagnostics.ping(host, count=count)

    def ping_many(self, hosts: list[str], count: int = 2) -> dict[str, PingResult | None]:
        """Ping several hosts concurrently."""
        return self._diagnostics.ping_many(hosts, count=count)

    def latency(self, host: str = PING_HOST) -> float | None:
        """Average round-trip latency in milliseconds."""
        result = self.ping(host, count=3)

        return result.average if result else None

    def packet_loss(self, host: str = PING_HOST, count: int = 10) -> float | None:
        """Packet loss to a host as a percentage."""
        result = self.ping(host, count=count)

        return result.packet_loss if result else None

    def reachable(self, host: str) -> bool:
        """Whether a host answers at all."""
        result = self.ping(host, count=1)

        return bool(result and result.reachable)

    def gateway(self) -> PingResult | None:
        """Ping the default gateway."""
        return self._diagnostics.gateway_ping()

    def internet(self) -> dict[str, PingResult | None]:
        """
        Ping two independent public resolvers.

        Two operators are used so that one provider's outage is not
        mistaken for the connection being down.
        """
        return self.ping_many([PING_HOST, SECONDARY_PING_HOST], count=2)

    def summary(self, host: str = PING_HOST) -> dict[str, Any]:
        """A compact latency and loss summary for one host."""
        result = self.ping(host, count=4)

        if result is None:
            return {"host": host, "reachable": False}

        return {
            "host": host,
            "reachable": result.reachable,
            "transmitted": result.transmitted,
            "received": result.received,
            "packet_loss_percent": result.packet_loss,
            "min_ms": result.minimum,
            "average_ms": result.average,
            "max_ms": result.maximum,
            # PingResult.duration is milliseconds, not seconds.
            "duration_ms": result.duration,
        }
