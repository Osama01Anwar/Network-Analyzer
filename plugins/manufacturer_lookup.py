"""
MAC address to hardware manufacturer lookup.

Resolves the OUI -- the first three octets of a MAC, assigned by the IEEE
to a specific vendor -- into a manufacturer name. This is what turns a
LAN scan from a list of anonymous addresses into something a person can
act on: "Espressif" is an IoT device, "Hewlett Packard" is the printer.

The lookup works offline from a bundled database at ``data/oui.json``,
seeded with the vendors common on a home or small-office network. The
full IEEE registry is roughly 35,000 entries and 4 MB; it can be
imported with :func:`update_from_ieee` when a machine has internet
access and the extra coverage is wanted.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Final

from core.logger import Logger
from utils.constants import OUI_DATABASE
from utils.converters import mac_to_oui, normalize_mac

logger = Logger.get(__name__)

IEEE_OUI_URL: Final = "https://standards-oui.ieee.org/oui/oui.csv"

#: Locally administered MACs have bit 1 of the first octet set. They are
#: randomised by the device, not assigned by the IEEE, so no vendor
#: lookup can succeed and reporting "Unknown" would be misleading.
_LOCALLY_ADMINISTERED_MASK: Final = 0b00000010

#: Vendors common on home and small-office networks. Prefixes are the
#: six hex digits of the OUI, upper-case and without separators.
SEED_VENDORS: Final[dict[str, str]] = {
    "000C29": "VMware",
    "005056": "VMware",
    "001C42": "Parallels",
    "0003FF": "Microsoft (Hyper-V)",
    "00155D": "Microsoft (Hyper-V)",
    "0050F2": "Microsoft",
    "080027": "Oracle VirtualBox",
    "0A0027": "Oracle VirtualBox",
    "00FF7B": "TAP-Windows Adapter",
    "001A11": "Google",
    "3C5AB4": "Google",
    "F4F5D8": "Google",
    "DCA632": "Raspberry Pi",
    "B827EB": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "2CCF67": "Raspberry Pi",
    "001132": "Synology",
    "0011D8": "ASUSTek",
    "1C872C": "ASUSTek",
    "AC220B": "ASUSTek",
    "6C0B5E": "Realtek",
    "00E04C": "Realtek",
    "525400": "QEMU/KVM",
    "001B63": "Apple",
    "3C0754": "Apple",
    "A45E60": "Apple",
    "F0989D": "Apple",
    "8C8590": "Apple",
    "DC2B2A": "Apple",
    "001DD8": "Microsoft",
    "0017FA": "Microsoft",
    "5C9A35": "Intel",
    "68C6AC": "Intel",
    "001B21": "Intel",
    "00A0C9": "Intel",
    "3C970E": "Intel",
    "94E6F7": "Intel",
    "001E10": "Nokia",
    "C83A35": "Tenda",
    "001478": "TP-Link",
    "50C7BF": "TP-Link",
    "6466B3": "TP-Link",
    "A42BB0": "TP-Link",
    "D8474D": "TP-Link",
    "001FC6": "ASUS",
    "0024B2": "Netgear",
    "20E52A": "Netgear",
    "A040A0": "Netgear",
    "001CF0": "D-Link",
    "1CBDB9": "D-Link",
    "0026F2": "Netgear",
    "18A6F7": "TP-Link",
    "84D81B": "ZTE",
    "0015EB": "ZTE",
    "4C1FCC": "Huawei",
    "00E0FC": "Huawei",
    "283152": "Huawei",
    "48DB50": "Huawei",
    "0018DE": "Intel",
    "5CF9DD": "Dell",
    "B8CA3A": "Dell",
    "00188B": "Dell",
    "F8BC12": "Dell",
    "3C2AF4": "Brother",
    "008077": "Brother",
    "001B78": "Hewlett Packard",
    "3822D6": "Hewlett Packard",
    "9C8E99": "Hewlett Packard",
    "E4E749": "Hewlett Packard",
    "001321": "Hewlett Packard",
    "00265A": "D-Link",
    "24DBAD": "ShenZhen",
    "7CDFA1": "Espressif",
    "240AC4": "Espressif",
    "3C6105": "Espressif",
    "84F3EB": "Espressif",
    "A020A6": "Espressif",
    "8CAAB5": "Espressif",
    "EC6260": "Espressif",
    "5CCF7F": "Espressif",
    "18FE34": "Espressif",
    "600194": "Espressif",
    "001788": "Signify (Philips Hue)",
    "ECFABC": "Signify (Philips Hue)",
    "B0B21C": "Xiaomi",
    "286C07": "Xiaomi",
    "64B473": "Xiaomi",
    "F8A45F": "Xiaomi",
    "5CE50C": "Samsung",
    "002454": "Samsung",
    "3423BA": "Samsung",
    "8CC8CD": "Samsung",
    "C81EE7": "Samsung",
    "F409D8": "Samsung",
    "001E75": "LG Electronics",
    "00E091": "LG Electronics",
    "A816B2": "LG Electronics",
    "0007AB": "Samsung",
    "001CDF": "Belkin",
    "944452": "Belkin",
    "000E58": "Sonos",
    "5CAAFD": "Sonos",
    "B8E937": "Sonos",
    "18B430": "Nest Labs",
    "641666": "Amazon",
    "8871E5": "Amazon",
    "FC65DE": "Amazon",
    "44650D": "Amazon",
    "0C47C9": "Amazon",
    "68544C": "Ubiquiti",
    "788A20": "Ubiquiti",
    "FCECDA": "Ubiquiti",
    "245A4C": "Ubiquiti",
    "002722": "Ubiquiti",
    "18E829": "Ubiquiti",
    "001560": "Cisco-Linksys",
    "00040D": "Avaya",
    "000420": "Cisco",
    "00000C": "Cisco",
    "0050BA": "D-Link",
    "001E58": "D-Link",
    "0022B0": "D-Link",
    "8C1445": "MikroTik",
    "4C5E0C": "MikroTik",
    "6C3B6B": "MikroTik",
    "E48D8C": "MikroTik",
    "DC9FDB": "MikroTik",
}


class ManufacturerLookup:
    """
    Resolves MAC addresses to manufacturer names.

    The database is loaded once and cached in memory. Lookups are
    thread-safe, because the scanner enriches devices from a worker pool.
    """

    def __init__(self, database: Path | None = None) -> None:
        self.database = database or OUI_DATABASE

        self._vendors: dict[str, str] = {}
        self._loaded = False
        self._lock = threading.Lock()

    def load(self) -> dict[str, str]:
        """
        Load the vendor database, seeding the file if it does not exist.

        Returns:
            The OUI-to-vendor mapping. Never raises: a corrupt or
            unreadable database falls back to the built-in seed, because
            a failed vendor lookup must not abort a LAN scan.
        """
        with self._lock:
            if self._loaded:
                return self._vendors

            vendors = dict(SEED_VENDORS)

            # An empty file counts as missing. The repository ships
            # data/oui.json as a zero-byte placeholder, and treating that
            # as "present but corrupt" would log a parse error on every
            # run while never repairing it.
            usable = self.database.exists() and self.database.stat().st_size > 0

            if not usable:
                self._write(vendors)

                self._vendors = vendors
                self._loaded = True

                return self._vendors

            try:
                loaded = json.loads(self.database.read_text(encoding="utf-8"))

                if isinstance(loaded, dict):
                    vendors.update({str(k).upper(): str(v) for k, v in loaded.items()})
                else:
                    logger.warning(
                        "%s does not contain a JSON object; rewriting it",
                        self.database.name,
                    )
                    self._write(vendors)
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Could not read %s (%s); rewriting it", self.database.name, exc)
                self._write(vendors)

            self._vendors = vendors
            self._loaded = True

            return self._vendors

    def _write(self, vendors: dict[str, str]) -> None:
        """Persist the vendor database, logging rather than raising on failure."""
        try:
            self.database.parent.mkdir(parents=True, exist_ok=True)
            self.database.write_text(
                json.dumps(vendors, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            logger.info("Wrote %s vendor entries to %s", len(vendors), self.database.name)
        except OSError as exc:
            logger.warning("Could not write %s: %s", self.database.name, exc)

    @staticmethod
    def is_randomized(mac: str) -> bool:
        """
        Whether a MAC is locally administered, i.e. randomised.

        Modern phones randomise their MAC per network for privacy. Such
        an address has no manufacturer, so reporting one would be wrong.
        """
        cleaned = normalize_mac(mac).replace(":", "")

        if len(cleaned) < 2:
            return False

        try:
            return bool(int(cleaned[:2], 16) & _LOCALLY_ADMINISTERED_MASK)
        except ValueError:
            return False

    def lookup(self, mac: str) -> str:
        """
        Return the manufacturer for a MAC address.

        Args:
            mac: MAC address in any common separator format.

        Returns:
            The vendor name, ``"Randomized"`` for a locally administered
            address, or an empty string when the OUI is not in the
            database.
        """
        if not mac:
            return ""

        if self.is_randomized(mac):
            return "Randomized"

        return self.load().get(mac_to_oui(mac), "")

    def lookup_many(self, macs: list[str]) -> dict[str, str]:
        """Resolve several MAC addresses at once."""
        return {mac: self.lookup(mac) for mac in macs}

    def add(self, oui: str, vendor: str, persist: bool = True) -> None:
        """
        Add or override a single vendor entry.

        Args:
            oui: Six hex digits, with or without separators.
            vendor: Manufacturer name.
            persist: Also write the database back to disk.
        """
        key = normalize_mac(oui).replace(":", "")[:6]

        vendors = self.load()
        vendors[key] = vendor

        if persist:
            self._write(vendors)

    def update_from_ieee(self, timeout: int = 30) -> int:
        """
        Replace the local database from the official IEEE registry.

        Downloads roughly 4 MB. Requires internet access.

        Returns:
            The number of entries imported, or ``0`` on failure. Never
            raises: an offline machine keeps its existing database.
        """
        import csv
        import io

        from services.requests_service import RequestsService

        text = RequestsService(timeout=timeout).get_text(IEEE_OUI_URL)

        if not text:
            logger.warning("Could not download the IEEE OUI registry")
            return 0

        vendors = dict(SEED_VENDORS)

        try:
            for row in csv.DictReader(io.StringIO(text)):
                assignment = (row.get("Assignment") or "").strip().upper()
                organization = (row.get("Organization Name") or "").strip()

                if len(assignment) == 6 and organization:
                    vendors[assignment] = organization
        except csv.Error as exc:
            logger.error("Malformed IEEE OUI registry: %s", exc)
            return 0

        self._write(vendors)

        with self._lock:
            self._vendors = vendors
            self._loaded = True

        return len(vendors)

    def __len__(self) -> int:
        return len(self.load())

    def __contains__(self, mac: str) -> bool:
        return bool(self.lookup(mac))


#: Shared instance, so the database is parsed once per process.
lookup_service = ManufacturerLookup()


def lookup_vendor(mac: str) -> str:
    """Resolve a MAC address to its manufacturer using the shared instance."""
    return lookup_service.lookup(mac)
