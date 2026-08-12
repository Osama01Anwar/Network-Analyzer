"""
Mobile hotspot status.

Reports whether this machine is sharing its connection. A running hotspot
explains an otherwise puzzling extra adapter, unexpected upload traffic
and a second DHCP scope on the same host.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.logger import Logger
from utils.exceptions import PermissionDeniedError, ScanError
from utils.helpers import run_command

logger = Logger.get(__name__)


@dataclass(slots=True)
class HotspotStatus:
    """The state of the hosted network or mobile hotspot."""

    supported: bool = False
    active: bool = False
    ssid: str = ""
    authentication: str = ""
    clients: int = 0
    max_clients: int | None = None
    adapter: str = ""

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "supported": self.supported,
            "active": self.active,
            "ssid": self.ssid,
            "authentication": self.authentication,
            "clients": self.clients,
            "max_clients": self.max_clients,
            "adapter": self.adapter,
        }

    def __str__(self) -> str:
        if not self.supported:
            return "Hosted network not supported by this adapter"

        if not self.active:
            return "Hotspot inactive"

        return f"Hotspot '{self.ssid}' active with {self.clients} client(s)"


class HotspotMonitor:
    """Reads mobile hotspot and hosted-network status."""

    @staticmethod
    def status() -> HotspotStatus:
        """
        Read the hosted-network status.

        Modern Windows replaced the ``hostednetwork`` API with Mobile
        Hotspot, which has no command-line interface. Where the legacy
        command still reports, its answer is used; otherwise the
        wireless adapter list is used to infer that a hotspot is running,
        since Windows creates a virtual adapter for it.
        """
        status = HotspotStatus()

        returncode, stdout, _ = run_command(
            ["netsh", "wlan", "show", "hostednetwork"],
            timeout=15,
        )

        if returncode == 0 and stdout:
            # Support is reported as its own "Yes"/"No" field. Searching
            # the whole output for "not supported" misreads the far more
            # common "Hosted network supported : No" as supported.
            status.supported = True

            for line in stdout.splitlines():
                if ":" not in line:
                    continue

                key, _, value = line.partition(":")
                key = key.strip().casefold()
                value = value.strip()

                if key == "hosted network supported":
                    status.supported = value.casefold().startswith("yes")
                elif key == "status":
                    status.active = value.casefold() == "started"
                elif key == "ssid name":
                    status.ssid = value.strip('"')
                elif key == "authentication":
                    status.authentication = value
                elif key == "number of clients":
                    status.clients = int(value) if value.isdigit() else 0
                elif key == "max number of clients":
                    status.max_clients = int(value) if value.isdigit() else None

        # Windows names the Mobile Hotspot's virtual radio "Local Area
        # Connection* N" and marks it wireless. One that is *up* while
        # the real Wi-Fi adapter is also up means a hotspot is running.
        if not status.active:
            status.adapter = HotspotMonitor._hotspot_adapter()
            status.active = bool(status.adapter)

            if status.active:
                status.supported = True

        return status

    @staticmethod
    def _hotspot_adapter() -> str:
        """Return the name of an active hotspot virtual adapter, if any."""
        try:
            from services import windows_api

            adapters = windows_api.get_adapters()
        except OSError as exc:
            logger.debug("Could not enumerate adapters for hotspot check: %s", exc)

            return ""

        for adapter in adapters:
            if not adapter.is_wireless or not adapter.is_up:
                continue

            if adapter.name.casefold().startswith("local area connection*"):
                return adapter.name

        return ""

    @staticmethod
    def start(ssid: str, key: str) -> bool:
        """
        Start the legacy hosted network.

        Args:
            ssid: Network name to broadcast.
            key: Passphrase, at least 8 characters.

        Raises:
            PermissionDeniedError: If the process is not elevated.
            ScanError: If Windows refused to start it, which on current
                builds usually means the legacy API is unavailable and
                Mobile Hotspot must be used from Settings instead.
        """
        from utils.permissions import require_admin

        require_admin("Starting a hosted network")

        if len(key) < 8:
            raise ScanError("A hosted network key must be at least 8 characters")

        configure = run_command(
            [
                "netsh",
                "wlan",
                "set",
                "hostednetwork",
                "mode=allow",
                f"ssid={ssid}",
                f"key={key}",
            ],
            timeout=20,
        )

        if configure[0] != 0:
            raise ScanError(f"Could not configure the hosted network: {configure[2].strip()}")

        returncode, stdout, stderr = run_command(
            ["netsh", "wlan", "start", "hostednetwork"],
            timeout=20,
        )

        if returncode != 0:
            raise ScanError(
                f"Could not start the hosted network: {stderr.strip() or stdout.strip()}"
            )

        logger.info("Started hosted network %r", ssid)

        return True

    @staticmethod
    def stop() -> bool:
        """
        Stop the legacy hosted network.

        Raises:
            PermissionDeniedError: If the process is not elevated.
        """
        from utils.permissions import require_admin

        require_admin("Stopping a hosted network")

        returncode, _, stderr = run_command(
            ["netsh", "wlan", "stop", "hostednetwork"],
            timeout=20,
        )

        if returncode != 0:
            logger.warning("Could not stop the hosted network: %s", stderr.strip())

            return False

        logger.info("Stopped the hosted network")

        return True

    def summary(self) -> dict[str, Any]:
        """A compact summary of hotspot state."""
        return self.status().as_dict()


#: Shared monitor.
hotspot = HotspotMonitor()

__all__ = ["HotspotMonitor", "HotspotStatus", "hotspot", "PermissionDeniedError"]
