"""
HTTP-backed network utilities: connectivity checks and public IP lookup.

Public-IP providers rate-limit aggressively -- ipapi.co allows roughly
30 requests per minute from an address and then returns 429 for everyone
behind that NAT. A single hard-coded provider therefore fails silently
and often, so several are tried in turn and the result is cached.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Final

import requests

from core.logger import Logger

logger = Logger.get(__name__)

DEFAULT_TIMEOUT: Final = 5

#: How long a successful public-IP lookup is reused, in seconds. A public
#: address rarely changes, and this keeps the app well inside every
#: provider's rate limit even with several listeners polling.
PUBLIC_IP_TTL: Final = 300

#: Endpoints used to confirm connectivity. Each returns 204 with no body,
#: so a captive portal that injects a login page fails the check rather
#: than passing it -- which is the behaviour we want.
CONNECTIVITY_URLS: Final = (
    ("https://clients3.google.com/generate_204", 204),
    ("https://www.msftconnecttest.com/connecttest.txt", 200),
    ("https://cloudflare.com/cdn-cgi/trace", 200),
)


@dataclass(slots=True)
class PublicIP:
    """Public address and the geolocation data that came with it."""

    ip: str
    isp: str = ""
    organization: str = ""
    city: str = ""
    region: str = ""
    country: str = ""
    postal: str = ""
    timezone: str = ""
    latitude: float | None = None
    longitude: float | None = None
    provider: str = ""
    """Which endpoint answered, useful when diagnosing bad geolocation."""


def _parse_ipapi(data: dict[str, Any]) -> PublicIP:
    """Parse an ipapi.co response."""
    return PublicIP(
        ip=data.get("ip", ""),
        isp=data.get("org", ""),
        organization=data.get("org", ""),
        city=data.get("city", ""),
        region=data.get("region", ""),
        country=data.get("country_name", ""),
        postal=data.get("postal", ""),
        timezone=data.get("timezone", ""),
        latitude=data.get("latitude"),
        longitude=data.get("longitude"),
        provider="ipapi.co",
    )


def _parse_ipinfo(data: dict[str, Any]) -> PublicIP:
    """Parse an ipinfo.io response, whose "loc" packs lat/long together."""
    latitude, _, longitude = data.get("loc", "").partition(",")

    return PublicIP(
        ip=data.get("ip", ""),
        isp=data.get("org", ""),
        organization=data.get("org", ""),
        city=data.get("city", ""),
        region=data.get("region", ""),
        country=data.get("country", ""),
        postal=data.get("postal", ""),
        timezone=data.get("timezone", ""),
        latitude=float(latitude) if latitude else None,
        longitude=float(longitude) if longitude else None,
        provider="ipinfo.io",
    )


def _parse_ipwhois(data: dict[str, Any]) -> PublicIP:
    """Parse an ipwho.is response."""
    connection = data.get("connection") or {}

    return PublicIP(
        ip=data.get("ip", ""),
        isp=connection.get("isp", ""),
        organization=connection.get("org", ""),
        city=data.get("city", ""),
        region=data.get("region", ""),
        country=data.get("country", ""),
        postal=data.get("postal", ""),
        timezone=(data.get("timezone") or {}).get("id", ""),
        latitude=data.get("latitude"),
        longitude=data.get("longitude"),
        provider="ipwho.is",
    )


#: Providers tried in order. Each is (url, parser).
PUBLIC_IP_PROVIDERS: Final[tuple[tuple[str, Callable[[dict[str, Any]], PublicIP]], ...]] = (
    ("https://ipapi.co/json/", _parse_ipapi),
    ("https://ipinfo.io/json", _parse_ipinfo),
    ("https://ipwho.is/", _parse_ipwhois),
)


class RequestsService:
    """
    HTTP helpers built on a pooled :class:`requests.Session`.

    A shared session reuses TCP connections, which matters because the
    internet listener polls connectivity every few seconds.
    """

    def __init__(self, timeout: int = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "NetworkAnalyzer/1.0"})

        self._cached_ip: PublicIP | None = None
        self._cached_at: float = 0.0
        self._lock = threading.Lock()

    def is_internet_available(self) -> bool:
        """
        Whether the internet is reachable.

        Tries each connectivity endpoint until one responds with the
        status it is supposed to. Returns ``False`` only if every
        endpoint fails, so one provider being down is not mistaken for
        the connection being down.
        """
        for url, expected in CONNECTIVITY_URLS:
            try:
                response = self._session.get(url, timeout=self.timeout)

                if response.status_code == expected:
                    return True

                logger.debug(
                    "Connectivity check %s returned %s, expected %s",
                    url,
                    response.status_code,
                    expected,
                )
            except requests.RequestException as exc:
                logger.debug("Connectivity check %s failed: %s", url, exc)

        return False

    def public_ip(self, force: bool = False) -> PublicIP | None:
        """
        Look up this machine's public address and geolocation.

        Args:
            force: Bypass the cache and re-query the providers.

        Returns:
            A :class:`PublicIP`, or ``None`` if every provider failed.
            The reason for each failure is logged rather than discarded,
            which is what makes a rate-limit diagnosable.
        """
        with self._lock:
            fresh = time.monotonic() - self._cached_at < PUBLIC_IP_TTL

            if self._cached_ip is not None and fresh and not force:
                return self._cached_ip

        for url, parse in PUBLIC_IP_PROVIDERS:
            try:
                response = self._session.get(url, timeout=self.timeout)

                if response.status_code == 429:
                    logger.warning("Public IP provider %s is rate limiting", url)
                    continue

                response.raise_for_status()

                result = parse(response.json())

                if not result.ip:
                    logger.debug("Public IP provider %s returned no address", url)
                    continue

                with self._lock:
                    self._cached_ip = result
                    self._cached_at = time.monotonic()

                return result

            except (requests.RequestException, ValueError) as exc:
                logger.debug("Public IP provider %s failed: %s", url, exc)

        logger.warning("Every public IP provider failed; returning cached or none")

        with self._lock:
            return self._cached_ip

    def get_json(self, url: str, **kwargs: Any) -> dict[str, Any] | None:
        """Fetch and decode a JSON document, or ``None`` on failure."""
        try:
            response = self._session.get(url, timeout=self.timeout, **kwargs)
            response.raise_for_status()

            return response.json()
        except (requests.RequestException, ValueError) as exc:
            logger.debug("GET %s failed: %s", url, exc)
            return None

    def get_text(self, url: str, **kwargs: Any) -> str | None:
        """Fetch a document as text, or ``None`` on failure."""
        try:
            response = self._session.get(url, timeout=self.timeout, **kwargs)
            response.raise_for_status()

            return response.text
        except requests.RequestException as exc:
            logger.debug("GET %s failed: %s", url, exc)
            return None

    def close(self) -> None:
        """Close the underlying session and release its connections."""
        self._session.close()

    def __enter__(self) -> RequestsService:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
