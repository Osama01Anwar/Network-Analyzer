"""
Traceroute execution and path analysis.

A focused facade over :class:`~core.diagnostics.Diagnostics`, adding the
interpretation that makes a hop list useful: where the path leaves the
local network, and which hop introduces the most delay.
"""

from __future__ import annotations

from typing import Any

from core.diagnostics import Diagnostics, TraceHop
from utils.constants import PING_HOST
from utils.validators import is_private_ip


class TracerouteManager:
    """Path discovery between this machine and a destination."""

    def __init__(self, diagnostics: Diagnostics | None = None) -> None:
        self._diagnostics = Diagnostics() if diagnostics is None else diagnostics

    def trace(self, host: str = PING_HOST, max_hops: int = 30) -> list[TraceHop]:
        """
        Trace the route to a host.

        Args:
            host: Destination hostname or IP.
            max_hops: Maximum hops before giving up.
        """
        return self._diagnostics.traceroute(host, max_hops=max_hops)

    def hop_count(self, host: str = PING_HOST) -> int:
        """The number of hops to a destination."""
        return len(self.trace(host))

    @staticmethod
    def responding(hops: list[TraceHop]) -> list[TraceHop]:
        """Hops that answered, discarding timed-out ones."""
        return [hop for hop in hops if hop.address and hop.latency is not None]

    @staticmethod
    def private_hops(hops: list[TraceHop]) -> list[TraceHop]:
        """
        Hops inside private address space.

        These are the local network and the ISP's internal
        infrastructure; where they end is where traffic leaves your
        control, which is the boundary that matters when apportioning
        blame for latency.
        """
        return [hop for hop in hops if hop.address and is_private_ip(hop.address)]

    def exit_hop(self, hops: list[TraceHop]) -> TraceHop | None:
        """The first public hop, i.e. where traffic leaves the local network."""
        for hop in hops:
            if hop.address and not is_private_ip(hop.address):
                return hop

        return None

    @staticmethod
    def slowest_hop(hops: list[TraceHop]) -> TraceHop | None:
        """The hop with the highest round-trip time."""
        responding = [hop for hop in hops if hop.latency is not None]

        return max(responding, key=lambda hop: hop.latency or 0) if responding else None

    @staticmethod
    def biggest_jump(hops: list[TraceHop]) -> tuple[TraceHop, float] | None:
        """
        The hop that adds the most latency over its predecessor.

        More diagnostic than the slowest hop: latency is cumulative
        along a path, so the largest *increase* localises the bottleneck
        whereas the largest total merely identifies the farthest hop
        that answered.

        Returns:
            ``(hop, added_ms)``, or ``None`` if fewer than two hops
            responded.
        """
        responding = [hop for hop in hops if hop.latency is not None]

        if len(responding) < 2:
            return None

        worst: tuple[TraceHop, float] | None = None

        for previous, current in zip(responding, responding[1:], strict=False):
            delta = (current.latency or 0) - (previous.latency or 0)

            if worst is None or delta > worst[1]:
                worst = (current, delta)

        return worst

    def analyse(self, host: str = PING_HOST) -> dict[str, Any]:
        """
        Trace a route and summarise what the path reveals.

        Returns:
            Hop list plus derived findings: total hops, how many
            responded, where traffic exits the local network, and the
            hop adding the most delay.
        """
        hops = self.trace(host)
        responding = self.responding(hops)
        exit_hop = self.exit_hop(hops)
        jump = self.biggest_jump(hops)

        return {
            "host": host,
            "hops": len(hops),
            "responding": len(responding),
            "timed_out": len(hops) - len(responding),
            "local_hops": len(self.private_hops(hops)),
            "exit_hop": ({"hop": exit_hop.hop, "address": exit_hop.address} if exit_hop else None),
            "slowest": (
                {
                    "hop": slowest.hop,
                    "address": slowest.address,
                    "latency_ms": slowest.latency,
                }
                if (slowest := self.slowest_hop(hops))
                else None
            ),
            "biggest_jump": (
                {
                    "hop": jump[0].hop,
                    "address": jump[0].address,
                    "added_ms": round(jump[1], 2),
                }
                if jump
                else None
            ),
            "path": [
                {
                    "hop": hop.hop,
                    "address": hop.address,
                    "hostname": hop.hostname,
                    "latency_ms": hop.latency,
                }
                for hop in hops
            ],
        }
