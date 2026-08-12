"""
pywifi-backed wireless scanning.

This is the *fallback* Wi-Fi backend. :mod:`services.netsh_service` is
preferred because pywifi cannot report the connected network's BSSID or
RSSI, enumerate saved profiles, or detect hidden SSIDs. pywifi is kept
because it works without shelling out and gives a second opinion when a
``netsh`` scan returns nothing.
"""

from __future__ import annotations

import logging
import time

import pywifi
from pywifi import const

from core.logger import Logger
from models.wifi_network import WiFiNetwork

logger = Logger.get(__name__)

# pywifi's package __init__ calls setLevel(INFO) on its own logger at
# import time, which overrides the suppression applied in Logger.initialize.
# It then logs a five-line block per saved profile -- on a machine with
# 20-odd remembered networks that buries every other message. Lowering it
# here, after the import, is the only ordering that reliably wins.
logging.getLogger("pywifi").setLevel(logging.WARNING)

AUTH_MAP = {
    const.AUTH_ALG_OPEN: "Open",
    const.AUTH_ALG_SHARED: "Shared",
}

AKM_MAP = {
    const.AKM_TYPE_NONE: "Open",
    const.AKM_TYPE_WPA: "WPA",
    const.AKM_TYPE_WPAPSK: "WPA-PSK",
    const.AKM_TYPE_WPA2: "WPA2",
    const.AKM_TYPE_WPA2PSK: "WPA2-PSK",
}


#: Re-exported so existing imports of ``WiFiNetwork`` from this module
#: keep working. The canonical definition is in models.wifi_network.
__all__ = ["PyWiFiService", "WiFiNetwork", "AUTH_MAP", "AKM_MAP"]


class PyWiFiService:
    """
    Wrapper around pywifi.
    """

    def __init__(self) -> None:
        self._wifi = pywifi.PyWiFi()

    def interfaces(self):
        return self._wifi.interfaces()

    def first_interface(self):
        interfaces = self.interfaces()

        if not interfaces:
            return None

        return interfaces[0]

    def connected_ssid(self) -> str:
        """
        Best-effort SSID of the current connection.

        pywifi exposes no "currently associated network" call. The old
        implementation called ``interface.network_profile()``, which does
        not exist on the Interface class, so this raised ``AttributeError``
        on every invocation. The real API is ``network_profiles()``, which
        lists *saved* profiles and cannot say which one is active.

        The single saved profile is returned when there is exactly one,
        since that is then unambiguous. Otherwise this returns an empty
        string: use :class:`services.netsh_service.NetshService`, which
        reports the associated SSID authoritatively.
        """
        interface = self.first_interface()

        if interface is None or not self.is_connected():
            return ""

        try:
            profiles = interface.network_profiles()
        except Exception as exc:
            logger.debug("pywifi could not list network profiles: %s", exc)
            return ""

        if profiles and len(profiles) == 1:
            return getattr(profiles[0], "ssid", "") or ""

        return ""

    def status(self) -> int:
        interface = self.first_interface()

        if interface is None:
            return const.IFACE_DISCONNECTED

        return interface.status()

    def is_connected(self) -> bool:
        return self.status() == const.IFACE_CONNECTED

    def scan(self) -> list[WiFiNetwork]:
        interface = self.first_interface()

        if interface is None:
            return []

        interface.scan()

        time.sleep(3)

        results = interface.scan_results()

        networks: list[WiFiNetwork] = []

        seen: set[tuple[str, str]] = set()

        for result in results:
            key = (result.ssid, result.bssid)

            if key in seen:
                continue

            seen.add(key)

            auth = AUTH_MAP.get(
                result.auth,
                str(result.auth),
            )

            encryption = ", ".join(AKM_MAP.get(item, str(item)) for item in result.akm)

            networks.append(
                WiFiNetwork(
                    ssid=result.ssid,
                    bssid=result.bssid,
                    signal=result.signal,
                    frequency=result.freq,
                    auth=auth,
                    encryption=encryption,
                )
            )

        networks.sort(
            key=lambda x: x.signal,
            reverse=True,
        )

        return networks
