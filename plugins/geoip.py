"""
IP geolocation.

Locates arbitrary public addresses -- a traceroute hop, a remote peer a
process is talking to -- not just this machine's own public IP, which
:mod:`core.public_ip` already covers.

Results are cached: geolocation providers rate-limit aggressively, and a
traceroute produces a dozen lookups at once.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Final

from core.logger import Logger
from services.requests_service import RequestsService
from utils.validators import is_private_ip, validate_ip

logger = Logger.get(__name__)

#: Provider endpoint. ``{ip}`` is substituted with the target address.
PROVIDER: Final = "https://ipwho.is/{ip}"

CACHE_LIMIT: Final = 500


@dataclass(slots=True)
class Location:
    """Where an IP address appears to be."""

    ip: str
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    latitude: float | None = None
    longitude: float | None = None
    isp: str = ""
    organization: str = ""
    timezone: str = ""
    is_private: bool = False

    @property
    def summary(self) -> str:
        """City, region and country, omitting whichever are unknown."""
        if self.is_private:
            return "private network"

        parts = [part for part in (self.city, self.region, self.country) if part]

        return ", ".join(parts) or "unknown"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "region": self.region,
            "city": self.city,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "isp": self.isp,
            "organization": self.organization,
            "timezone": self.timezone,
            "private": self.is_private,
            "summary": self.summary,
        }

    def __str__(self) -> str:
        return f"{self.ip}: {self.summary}"


class GeoIP:
    """
    Locates IP addresses, with caching.

    Args:
        service: HTTP client. One is created if omitted.
    """

    def __init__(self, service: RequestsService | None = None) -> None:
        self._requests = RequestsService() if service is None else service
        self._cache: dict[str, Location] = {}
        self._lock = threading.Lock()

    def locate(self, address: str) -> Location | None:
        """
        Locate an IP address.

        Private and loopback addresses are answered locally without a
        network call: no provider can place them, and asking wastes a
        request from a rate-limited budget.

        Args:
            address: The IPv4 or IPv6 address to locate.

        Returns:
            A :class:`Location`, or ``None`` if the address is invalid or
            every provider failed.
        """
        if not validate_ip(address):
            return None

        with self._lock:
            cached = self._cache.get(address)

        if cached is not None:
            return cached

        if is_private_ip(address):
            location = Location(ip=address, is_private=True)
            self._store(address, location)

            return location

        data = self._requests.get_json(PROVIDER.format(ip=address))

        if not data or not data.get("success", True):
            logger.debug("Could not locate %s", address)

            return None

        connection = data.get("connection") or {}
        timezone = data.get("timezone") or {}

        location = Location(
            ip=data.get("ip", address),
            country=data.get("country", ""),
            country_code=data.get("country_code", ""),
            region=data.get("region", ""),
            city=data.get("city", ""),
            latitude=data.get("latitude"),
            longitude=data.get("longitude"),
            isp=connection.get("isp", ""),
            organization=connection.get("org", ""),
            timezone=timezone.get("id", "") if isinstance(timezone, dict) else "",
        )

        self._store(address, location)

        return location

    def _store(self, address: str, location: Location) -> None:
        """Cache a result, evicting the oldest entry when full."""
        with self._lock:
            if len(self._cache) >= CACHE_LIMIT:
                self._cache.pop(next(iter(self._cache)), None)

            self._cache[address] = location

    def locate_many(self, addresses: list[str]) -> dict[str, Location | None]:
        """Locate several addresses, reusing cached results."""
        return {address: self.locate(address) for address in addresses}

    def countries(self, addresses: list[str]) -> dict[str, int]:
        """
        Count how many of ``addresses`` are in each country.

        Used to characterise where a machine's traffic is going.
        """
        counts: dict[str, int] = {}

        for location in self.locate_many(addresses).values():
            if location is None or location.is_private:
                continue

            key = location.country or "Unknown"
            counts[key] = counts.get(key, 0) + 1

        return dict(sorted(counts.items(), key=lambda item: item[1], reverse=True))

    def clear(self) -> None:
        """Discard cached results."""
        with self._lock:
            self._cache.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


#: Shared instance, so the cache is process-wide.
geoip = GeoIP()


def locate(address: str) -> Location | None:
    """Locate an IP address using the shared instance."""
    return geoip.locate(address)
