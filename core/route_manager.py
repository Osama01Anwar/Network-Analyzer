"""
Routing table inspection.

Parses ``route print`` into structured entries. Windows offers no API
for this that is simpler than the command, and the output columns are
positional rather than labelled, so parsing is stable across locales.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final

from core.logger import Logger
from utils.helpers import run_command

logger = Logger.get(__name__)

#: A route line: destination, netmask, gateway, interface, metric.
#: The gateway column may read "On-link" instead of an address.
_ROUTE_LINE: Final = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\S+)\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d+)\s*$"
)


@dataclass(slots=True)
class Route:
    """One entry from the IPv4 routing table."""

    destination: str
    netmask: str
    gateway: str
    interface: str
    metric: int

    @property
    def is_default(self) -> bool:
        """Whether this is the default route."""
        return self.destination == "0.0.0.0" and self.netmask == "0.0.0.0"

    @property
    def is_on_link(self) -> bool:
        """Whether the destination is directly attached, with no next hop."""
        return self.gateway.casefold() == "on-link"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "destination": self.destination,
            "netmask": self.netmask,
            "gateway": self.gateway,
            "interface": self.interface,
            "metric": self.metric,
            "default": self.is_default,
            "on_link": self.is_on_link,
        }

    def __str__(self) -> str:
        return f"{self.destination}/{self.netmask} via {self.gateway} ({self.interface})"


class RouteManager:
    """The machine's IPv4 routing table."""

    def raw(self) -> str:
        """The unparsed output of ``route print -4``."""
        _, stdout, _ = run_command(["route", "print", "-4"], timeout=15)

        return stdout

    def routes(self) -> list[Route]:
        """
        Return every IPv4 route.

        Returns an empty list rather than raising if the command fails,
        so a routing view never takes down the caller.
        """
        output = self.raw()

        if not output:
            return []

        found: list[Route] = []

        for line in output.splitlines():
            match = _ROUTE_LINE.match(line)

            if match is None:
                continue

            destination, netmask, gateway, interface, metric = match.groups()

            found.append(
                Route(
                    destination=destination,
                    netmask=netmask,
                    gateway=gateway,
                    interface=interface,
                    metric=int(metric),
                )
            )

        return found

    def default_routes(self) -> list[Route]:
        """Every default route, lowest metric first."""
        defaults = [route for route in self.routes() if route.is_default]

        return sorted(defaults, key=lambda route: route.metric)

    def default_route(self) -> Route | None:
        """The default route currently in use, i.e. the lowest metric."""
        defaults = self.default_routes()

        return defaults[0] if defaults else None

    def route_for(self, destination: str) -> Route | None:
        """
        The route that would carry traffic to ``destination``.

        Applies longest-prefix match, the same rule the kernel uses, so
        the answer matches what the machine will actually do.
        """
        import ipaddress

        try:
            target = ipaddress.IPv4Address(destination)
        except ipaddress.AddressValueError:
            return None

        best: Route | None = None
        best_prefix = -1

        for route in self.routes():
            try:
                network = ipaddress.IPv4Network(
                    f"{route.destination}/{route.netmask}",
                    strict=False,
                )
            except ValueError:
                continue

            if target in network and network.prefixlen > best_prefix:
                best = route
                best_prefix = network.prefixlen

        return best

    def summary(self) -> dict[str, Any]:
        """A compact summary of routing state."""
        routes = self.routes()
        default = self.default_route()

        return {
            "total": len(routes),
            "default": default.as_dict() if default else None,
            "default_count": len(self.default_routes()),
            "on_link": sum(1 for route in routes if route.is_on_link),
            "routes": [route.as_dict() for route in routes],
        }
