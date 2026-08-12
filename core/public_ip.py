"""
Public IP address and geolocation.

A focused facade over :class:`~services.requests_service.RequestsService`,
which handles provider fallback, rate limits and caching.
"""

from __future__ import annotations

from typing import Any

from services.requests_service import PublicIP, RequestsService


class PublicIPManager:
    """The machine's internet-facing address and where it appears to be."""

    def __init__(self, service: RequestsService | None = None) -> None:
        self._requests = RequestsService() if service is None else service

    def details(self, force: bool = False) -> PublicIP | None:
        """
        Full public-IP details including geolocation.

        Args:
            force: Bypass the cache and re-query the providers.
        """
        return self._requests.public_ip(force=force)

    def address(self) -> str:
        """The public IP address, or an empty string if unavailable."""
        details = self.details()

        return details.ip if details else ""

    def isp(self) -> str:
        """The ISP or hosting provider name."""
        details = self.details()

        return details.isp if details else ""

    def location(self) -> str:
        """City, region and country, omitting whichever are unknown."""
        details = self.details()

        if details is None:
            return ""

        parts = (details.city, details.region, details.country)

        return ", ".join(part for part in parts if part)

    def coordinates(self) -> tuple[float, float] | None:
        """Latitude and longitude, or ``None`` if unknown."""
        details = self.details()

        if details is None or details.latitude is None or details.longitude is None:
            return None

        return details.latitude, details.longitude

    def timezone(self) -> str:
        """The IANA timezone reported for the public address."""
        details = self.details()

        return details.timezone if details else ""

    def changed_since(self, previous: str) -> bool:
        """
        Whether the public address differs from ``previous``.

        An unavailable lookup returns ``False`` rather than a spurious
        change, so a transient provider outage is not reported as the
        ISP reassigning the address.
        """
        current = self.address()

        return bool(current) and current != previous

    def summary(self) -> dict[str, Any]:
        """A compact summary of the public-facing identity."""
        details = self.details()

        if details is None:
            return {
                "available": False,
                "ip": "",
                "isp": "",
                "location": "",
                "provider": "",
            }

        return {
            "available": True,
            "ip": details.ip,
            "isp": details.isp,
            "organization": details.organization,
            "location": self.location(),
            "postal": details.postal,
            "timezone": details.timezone,
            "coordinates": self.coordinates(),
            "provider": details.provider,
        }
