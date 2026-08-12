"""
MAC address utilities and vendor resolution.

A focused facade over :mod:`plugins.manufacturer_lookup`, which owns the
OUI database, plus the address-classification helpers that read from the
MAC itself.
"""

from __future__ import annotations

from typing import Any, Final

from plugins.manufacturer_lookup import ManufacturerLookup, lookup_service
from utils.converters import mac_to_oui, normalize_mac
from utils.validators import validate_mac

#: Bit 0 of the first octet marks a group (multicast) address.
_MULTICAST_MASK: Final = 0b00000001

#: Bit 1 of the first octet marks a locally administered address.
_LOCAL_MASK: Final = 0b00000010

BROADCAST: Final = "FF:FF:FF:FF:FF:FF"


class MACLookup:
    """Vendor resolution and classification for MAC addresses."""

    def __init__(self, service: ManufacturerLookup | None = None) -> None:
        self._service = lookup_service if service is None else service

    @staticmethod
    def normalize(mac: str) -> str:
        """Render a MAC as upper-case, colon-separated octets."""
        return normalize_mac(mac)

    @staticmethod
    def is_valid(mac: str) -> bool:
        """Whether a string is a well-formed MAC address."""
        return validate_mac(mac)

    @staticmethod
    def oui(mac: str) -> str:
        """The six-hex-digit vendor prefix."""
        return mac_to_oui(mac)

    @staticmethod
    def _first_octet(mac: str) -> int | None:
        """Parse the first octet, or ``None`` if the address is malformed."""
        cleaned = normalize_mac(mac).replace(":", "")

        if len(cleaned) < 2:
            return None

        try:
            return int(cleaned[:2], 16)
        except ValueError:
            return None

    @classmethod
    def is_locally_administered(cls, mac: str) -> bool:
        """
        Whether the address is locally administered, i.e. randomised.

        Phones and modern laptops randomise their MAC per network for
        privacy. Such an address is not registered to any vendor, so a
        lookup cannot succeed and reporting "Unknown" would misleadingly
        imply an incomplete database.
        """
        octet = cls._first_octet(mac)

        return bool(octet is not None and octet & _LOCAL_MASK)

    @classmethod
    def is_multicast(cls, mac: str) -> bool:
        """Whether the address is a group (multicast) address."""
        octet = cls._first_octet(mac)

        return bool(octet is not None and octet & _MULTICAST_MASK)

    @staticmethod
    def is_broadcast(mac: str) -> bool:
        """Whether the address is the broadcast address."""
        return normalize_mac(mac) == BROADCAST

    def vendor(self, mac: str) -> str:
        """
        The manufacturer for a MAC address.

        Returns ``"Randomized"`` for a locally administered address, or
        an empty string when the OUI is not in the database.
        """
        return self._service.lookup(mac)

    def vendors(self, macs: list[str]) -> dict[str, str]:
        """Resolve several MAC addresses at once."""
        return self._service.lookup_many(macs)

    def classify(self, mac: str) -> dict[str, Any]:
        """
        Everything derivable from a single MAC address.

        Returns:
            Validity, normalised form, OUI, vendor and address type.
        """
        normalized = self.normalize(mac)

        if not self.is_valid(normalized):
            return {"mac": mac, "valid": False}

        if self.is_broadcast(normalized):
            kind = "broadcast"
        elif self.is_multicast(normalized):
            kind = "multicast"
        elif self.is_locally_administered(normalized):
            kind = "randomized"
        else:
            kind = "universal"

        return {
            "mac": normalized,
            "valid": True,
            "oui": self.oui(normalized),
            "vendor": self.vendor(normalized),
            "type": kind,
            "randomized": kind == "randomized",
        }

    def update_database(self) -> int:
        """
        Refresh the OUI database from the IEEE registry.

        Returns:
            The number of entries imported, or ``0`` on failure.
        """
        return self._service.update_from_ieee()

    def __len__(self) -> int:
        return len(self._service)
